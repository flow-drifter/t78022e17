import { focusManager, onlineManager } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as http from "@/api/http";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import { chooseFilter } from "./provider-test-helpers";

type MockRoute = NonNullable<Parameters<typeof mockApi>[0]>[number];

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

async function chooseOption(comboboxName: string, optionName: string | RegExp) {
  const trigger = screen.getByRole("combobox", { name: comboboxName });
  fireEvent.click(trigger);
  await screen.findByRole("listbox");
  const opt = await screen.findByRole("option", { name: optionName });
  fireEvent.pointerDown(opt);
  fireEvent.pointerUp(opt);
  fireEvent.click(opt);
  await waitFor(() => expect(screen.queryByRole("listbox")).not.toBeInTheDocument());
}

async function listChoiceOptions(comboboxName: string): Promise<string[]> {
  const trigger = screen.getByRole("combobox", { name: comboboxName });
  fireEvent.click(trigger);
  const listbox = await screen.findByRole("listbox");
  const labels = within(listbox)
    .getAllByRole("option")
    .map((o) => o.textContent.trim());
  fireEvent.click(trigger);
  await waitFor(() => expect(screen.queryByRole("listbox")).not.toBeInTheDocument());
  return labels;
}

function coreSource() {
  return {
    id: "core",
    kind: "core" as const,
    name: "Picket Core",
    online: true,
    available: true,
    last_seen: null,
    diag_log: null,
  };
}

function edgeSource(
  id: string,
  name: string,
  overrides: {
    online?: boolean;
    available?: boolean;
    last_seen?: string | null;
    diag_log?: { destination: "ssd" | "journal"; reason?: string | null; lost?: number } | null;
  } = {},
) {
  return {
    id,
    kind: "edge" as const,
    name,
    online: overrides.online ?? true,
    available: overrides.available ?? true,
    last_seen: overrides.last_seen ?? "2026-12-19T12:00:00Z",
    diag_log: overrides.diag_log ?? null,
  };
}

function diagRow(id: string, at: string, text: string, severity = "info", extra: Record<string, unknown> = {}) {
  return { id, at, severity, text, ...extra };
}

function setupDiagApi(routes: MockRoute[]) {
  return mockApi([
    ...routes,
    { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
    { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
  ]);
}

describe("live Diagnostics parity (#1175–#1179, #1181)", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("keeps the log header while loading and the empty result while reading older pages", async () => {
    let first!: () => void;
    let older!: () => void;
    const firstPage = new Promise<void>((resolve) => { first = resolve; });
    const olderPage = new Promise<void>((resolve) => { older = resolve; });
    setupDiagApi([
      { method: "GET", path: "/diagnostics/sources", body: [coreSource()] },
      {
        method: "GET",
        path: "/diagnostics/core",
        body: async (call: Call) => {
          const more = call.query.has("cursor");
          await (more ? olderPage : firstPage);
          return { items: [], next_cursor: more ? null : "more", gap: null };
        },
      },
    ]);
    renderLive("/diagnostics");
    const loading = await screen.findByText("Loading diagnostic logs…");
    expect(loading.closest("output")).toHaveClass("loading-list");
    expect(screen.getByRole("columnheader", { name: "Message" })).toBeInTheDocument();

    first();
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
    expect(await screen.findByRole("button", { name: "Loading…" })).toBeDisabled();
    expect(screen.getByText(/No matches in the newest scanned log slice/)).toBeInTheDocument();
    expect(screen.queryByText("Loading diagnostic logs…")).not.toBeInTheDocument();
    older();
    expect(await screen.findByText("No matching log entries.")).toBeInTheDocument();
  });

  it("keeps gateway id 'core' distinct from Picket Core across picker, routes, reload, Back, process clearing, and links (#1175)", async () => {
    const downloadSpy = vi.spyOn(http, "download").mockImplementation(async (_p, _q, fallback, opts) => {
      opts?.onSaved?.({ name: fallback ?? "logs.txt", bytes: 128 });
    });

    const coreAlert = {
      id: 42,
      kind: "edge_activation_failed",
      dedupe_key: "edge_activation_failed:core",
      title: "Gateway core could not activate bundle",
      type: "operational",
      area: "health",
      severity: "critical",
      state: "open",
      edge: "core",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-12-19T11:55:00Z",
      last_seen: "2026-12-19T12:00:00Z",
      count: 1,
      resolved_by_hand: false,
      details: { stage: "activate", reason: "reload failed" },
    };

    const api = setupDiagApi([
      {
        method: "GET",
        path: "/diagnostics/sources",
        body: [coreSource(), edgeSource("core", "Core Gateway")],
      },
      {
        method: "GET",
        path: "/diagnostics/core",
        body: {
          items: [diagRow("c1", "2026-12-19T12:00:00Z", "core daemon log line", "info", { target: "picket_core::web" })],
          next_cursor: null,
          gap: null,
        },
      },
      {
        method: "GET",
        path: "/diagnostics/edges/core",
        body: (c: Call) => ({
          items: [
            diagRow(
              "e1",
              "2026-12-19T12:00:01Z",
              `gateway core (${c.query.get("process") ?? "edge"}) line`,
              "warn",
            ),
          ],
          next_cursor: null,
          gaps: [],
        }),
      },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "core",
              name: "Core Gateway",
              created_at: "2026-12-01T00:00:00Z",
              status: { edge: "core", online: true, last_seen: "2026-12-19T12:00:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/edges/core/status",
        body: {
          edge: "core",
          name: "Core Gateway",
          online: true,
          last_seen: "2026-12-19T12:00:00Z",
          alert_after_s: 120,
          conditions: [],
          requests: [],
          named: [],
        },
      },
      {
        method: "GET",
        path: "/edges/core/resolved",
        body: {
          id: "core",
          def: { id: "core", name: "Core Gateway", created_at: "2026-12-01T00:00:00Z" },
          effective: { key: "sha256:0000000000000000000000000000000000000000000000000000000000000000" },
          overrides: {},
        },
      },
      {
        method: "GET",
        path: "/unifi/controllers",
        body: [],
      },
      {
        method: "GET",
        path: "/unifi/devices",
        body: [],
      },
      {
        method: "GET",
        path: "/unifi/network-policies",
        body: [],
      },
      {
        method: "GET",
        path: "/alerts/42",
        body: { alert: coreAlert, history: [], history_dropped: 0, device_context: null, device_id: null },
      },
      {
        method: "GET",
        path: "/alerts",
        body: { items: [coreAlert], next_cursor: null },
      },
      {
        method: "GET",
        path: "/unifi/clients",
        body: [
          {
            id: "cli-1",
            edge: "core",
            mac: "aa:bb:cc:dd:ee:01",
            name: "Living Room TV",
            ips: ["198.51.100.20"],
            active: true,
            last_seen: "2026-12-19T12:00:00Z",
            profiles: [],
            allowed: [],
            effective: [],
            generation: "g1",
          },
        ],
      },
      { method: "GET", path: "/devices", body: { items: [], total: 0, complete: true, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/controller", body: null },
      { method: "GET", path: "/unifi/status", body: { edges: [] } },
      { method: "GET", path: "/unifi/writes", body: [] },
      { method: "GET", path: "/temp-allows", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/allow-grants", body: { items: [], next_cursor: null } },
    ]);

    // 1. Direct reload of gateway "core" with process=helper reads /diagnostics/edges/core, not /diagnostics/core.
    const view1 = renderLive("/diagnostics?gateway=core&process=helper");
    expect(await screen.findByText("gateway core (helper) line")).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Log source" })).toHaveTextContent("Core Gateway");
    expect(await listChoiceOptions("Log source")).toEqual(["Picket Core", "Core Gateway"]);
    expect(screen.getByRole("button", { name: "Clear process filter Helper" })).toHaveTextContent("Process: Helper");

    // Exporting gateway "core" hits /diagnostics/edges/core/export with process=helper.
    fireEvent.click(screen.getByRole("button", { name: "Download logs" }));
    await waitFor(() => expect(downloadSpy).toHaveBeenCalledTimes(1));
    expect(downloadSpy.mock.calls[0]?.[0]).toBe("/diagnostics/edges/core/export");
    expect(downloadSpy.mock.calls[0]?.[1]).toMatchObject({ process: "helper" });

    // Switching to Picket Core clears the gateway `process` parameter and reads /diagnostics/core.
    await chooseOption("Log source", "Picket Core");
    expect(await screen.findByText("core daemon log line")).toBeInTheDocument();
    expect(window.location.pathname).toBe("/diagnostics");
    expect(window.location.search).toBe("");
    expect(screen.queryByRole("button", { name: /process filter/ })).not.toBeInTheDocument();

    // Browser Back pops the history entry pushed by the picker and restores /diagnostics?gateway=core&process=helper.
    act(() => {
      window.history.back();
    });
    expect(await screen.findByText("gateway core (helper) line")).toBeInTheDocument();
    expect(window.location.search).toBe("?gateway=core&process=helper");
    expect(screen.getByRole("combobox", { name: "Log source" })).toHaveTextContent("Core Gateway");
    view1.unmount();

    // 2. Deep link /diagnostics?process=helper strips stale `process` param.
    const view2 = renderLive("/diagnostics?process=helper");
    expect(await screen.findByText("core daemon log line")).toBeInTheDocument();
    await waitFor(() => expect(window.location.search).toBe(""));
    view2.unmount();

    // 3. Gateway inspector links for gateway "core" point to /diagnostics?gateway=core.
    const view3 = renderLive("/unifi-devices/core");
    const openGwLogs = await screen.findByRole("link", { name: "View logs" });
    expect(openGwLogs).toHaveAttribute("href", "/diagnostics?gateway=core");
    view3.unmount();

    // 4. Alert inspector links for gateway "core" point to /diagnostics?gateway=core.
    const view4 = renderLive("/alerts/42");
    const alertGwLogs = await screen.findByRole("link", { name: /Gateway logs · Core Gateway/i });
    expect(alertGwLogs).toHaveAttribute("href", "/diagnostics?gateway=core&window=all");
    view4.unmount();

    // 5. Unassigned client inspector restores link to filtered Core logs.
    renderLive("/client-devices/core%7Ccli-1");
    expect(await screen.findByText("No assignment")).toBeInTheDocument();
    const viewLogsLink = screen.getByRole("link", { name: /View logs/i });
    expect(viewLogsLink).toHaveAttribute("href", "/diagnostics?q=core");
    expect(api.calls.some((c) => c.path === "/diagnostics/edges/core")).toBe(true);
  });

  it("distinguishes confirmed missing gateways, failed source discovery, offline gateways with back-link, reconnects, and scoped availability (#1175)", async () => {
    let sourcesFail = false;
    let offlineOnline = false;
    let failStream = false;

    const api = setupDiagApi([
      {
        method: "GET",
        path: "/diagnostics/sources",
        refuses: true,
        body: () => {
          if (sourcesFail) return reply(500, { error: { code: "internal", message: "sources boom" } });
          return [
            coreSource(),
            edgeSource("e-off", "Cabin gateway", { online: offlineOnline, available: offlineOnline }),
            edgeSource("e-flaky", "Flaky gateway", { online: true, available: true }),
          ];
        },
      },
      {
        method: "GET",
        path: "/diagnostics/core",
        body: { items: [diagRow("c1", "2026-12-19T12:00:00Z", "core healthy")], next_cursor: null, gap: null },
      },
      {
        method: "GET",
        path: "/diagnostics/edges/e-off",
        body: { items: [diagRow("o1", "2026-12-19T12:01:00Z", "cabin reconnected")], next_cursor: null, gaps: [] },
      },
      {
        method: "GET",
        path: "/diagnostics/edges/e-flaky",
        refuses: true,
        body: () =>
          failStream
            ? reply(503, { error: { code: "offline", message: "the edge isn't connected" } })
            : { items: [diagRow("f1", "2026-12-19T12:00:00Z", "direct stream ok")], next_cursor: null, gaps: [] },
      },
    ]);

    // 1. Confirmed missing gateway disables Download, never calls /diagnostics/gateways/missing-gw, and omits Open gateway.
    const v1 = renderLive("/diagnostics?gateway=missing-gw");
    expect(await screen.findByText("Gateway not found")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Download logs" })).toBeDisabled();
    expect(screen.queryByRole("link", { name: "Open gateway" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Search Core logs" })).toHaveAttribute("href", "/diagnostics?q=missing-gw");
    expect(api.calls.some((c) => c.path === "/diagnostics/edges/missing-gw")).toBe(false);
    v1.unmount();

    // 2. Offline gateway links back to /unifi/e-off, disables Download, and recovers on reconnect.
    const v2 = renderLive("/diagnostics?gateway=e-off");
    expect(await screen.findByText("Source unavailable")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open gateway" })).toHaveAttribute("href", "/unifi-devices/e-off");
    expect(screen.getByRole("button", { name: "Download logs" })).toBeDisabled();
    offlineOnline = true;
    fireEvent.click(screen.getByRole("button", { name: "Check availability" }));
    expect(await screen.findByText("cabin reconnected")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Download logs" })).toBeEnabled();
    v2.unmount();

    // 3. Failed source discovery still attempts direct stream read and reflects stream availability.
    sourcesFail = true;
    const v3 = renderLive("/diagnostics?gateway=e-flaky");
    expect(await screen.findByText("Could not load diagnostic sources")).toBeInTheDocument();
    expect(await screen.findByText("direct stream ok")).toBeInTheDocument();
    expect(screen.getByLabelText("Selected diagnostic scope")).toHaveTextContent(/Available/i);
    v3.unmount();

    // 4. Switching away from a 503-offline gateway to Core clears Unavailable cleanly.
    sourcesFail = false;
    failStream = true;
    renderLive("/diagnostics?gateway=e-flaky");
    expect(await screen.findByText("Source unavailable")).toBeInTheDocument();
    expect(screen.getByLabelText("Selected diagnostic scope")).toHaveTextContent(/Unavailable/i);
    await chooseOption("Log source", "Picket Core");
    expect(await screen.findByText("core healthy")).toBeInTheDocument();
    expect(screen.getByLabelText("Selected diagnostic scope")).toHaveTextContent(/Picket Core.*Available/i);
    expect(screen.getByRole("button", { name: "Download logs" })).toBeEnabled();
  });

  it.each([
    ["window=15m", { minutes: 15, severity: null, process: "edge", q: null }],
    ["window=1h", { minutes: 60, severity: null, process: "edge", q: null }],
    ["window=6h", { minutes: 360, severity: null, process: "edge", q: null }],
    ["window=24h", { minutes: 1440, severity: null, process: "edge", q: null }],
    ["window=72h&severity=warn&process=helper&q=timeout", { minutes: 4320, severity: "warn", process: "helper", q: "timeout" }],
    ["window=all", { minutes: null, severity: null, process: "edge", q: null }],
    ["window=99d&severity=__proto__&process=constructor", { minutes: 1440, severity: null, process: "edge", q: null }],
  ])("reads a link's filters, and takes the defaults for values it doesn't know: %s", async (search, want) => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-12-19T12:00:00.000Z"));
    const api = setupDiagApi([
      { method: "GET", path: "/diagnostics/sources", body: [coreSource(), edgeSource("e-home", "Home gateway")] },
      { method: "GET", path: "/diagnostics/edges/e-home", body: { items: [diagRow("r1", "2026-12-19T11:55:00Z", "newest row")], next_cursor: null, gaps: [] } },
    ]);
    renderLive(`/diagnostics?gateway=e-home&${search}`);
    expect(await screen.findByText("newest row")).toBeInTheDocument();
    const { query } = api.calls.find((c) => c.path === "/diagnostics/edges/e-home")!;
    // The clock runs on from noon while the page loads: whole minutes are exact enough.
    const from = query.get("from");
    expect(from && Math.round((Date.parse("2026-12-19T12:00:00Z") - Date.parse(from)) / 60_000)).toBe(want.minutes);
    expect([query.get("severity"), query.get("process") ?? "edge", query.get("q")]).toEqual([want.severity, want.process, want.q]);
  });

  it("supports All kept and 72h, preserves loaded history and scroll when pausing Follow, and recalculates relative bounds on filter changes (#1176)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-12-19T12:00:00.000Z"));
    const downloadSpy = vi.spyOn(http, "download").mockImplementation(async (_p, _q, fallback, opts) => {
      opts?.onSaved?.({ name: fallback ?? "logs.txt", bytes: 42 });
    });

    const edgeRequests: Array<{ from: string | null; to: string | null; cursor: string | null; q: string | null }> = [];
    let followTick = 0;

    setupDiagApi([
      { method: "GET", path: "/diagnostics/sources", body: [coreSource(), edgeSource("e-home", "Home gateway")] },
      {
        method: "GET",
        path: "/diagnostics/edges/e-home",
        body: (c: Call) => {
          const from = c.query.get("from");
          const to = c.query.get("to");
          const cursor = c.query.get("cursor");
          const q = c.query.get("q");
          edgeRequests.push({ from, to, cursor, q });

          if (from === null) {
            return {
              items: [diagRow("old-48h", "2026-12-17T06:00:00Z", "retained 54h old entry")],
              next_cursor: null,
              gaps: ["removed"],
            };
          }
          if (cursor === "p2") {
            return {
              items: [diagRow("r2", "2026-12-19T11:30:00Z", "page 2 in-window row")],
              next_cursor: "p3",
              gaps: ["dropped"],
            };
          }
          if (cursor === "p3") {
            return {
              items: [
                diagRow("r1", "2026-12-19T11:15:00Z", "page 3 after pause"),
                diagRow("r-stale", "2026-12-19T10:30:00Z", "page 3 out-of-window row"),
              ],
              next_cursor: null,
              gaps: [],
            };
          }
          followTick += 1;
          if (followTick >= 2) {
            return {
              items: [
                diagRow("r4", "2026-12-19T12:00:02Z", "live follow newest row"),
                diagRow("r3", "2026-12-19T11:55:00Z", "page 1 newest row"),
              ],
              next_cursor: "p2",
              gaps: [],
            };
          }
          return {
            items: [diagRow("r3", "2026-12-19T11:55:00Z", "page 1 newest row")],
            next_cursor: "p2",
            gaps: [],
          };
        },
      },
    ]);

    renderLive("/diagnostics?gateway=e-home&window=1h");
    expect(await screen.findByText("page 1 newest row")).toBeInTheDocument();

    // Load page 2 (adds r2 and "dropped" gap, with cursor p3).
    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    expect(await screen.findByText("page 2 in-window row")).toBeInTheDocument();
    expect(screen.getByText("Dropped log entries")).toBeInTheDocument();

    // Turn Follow ON -> merges newest r4 without duplicating r3 and preserves next_cursor p3.
    fireEvent.click(screen.getByRole("switch", { name: "Follow" }));
    expect(await screen.findByText("live follow newest row")).toBeInTheDocument();
    expect(screen.getAllByText("page 1 newest row")).toHaveLength(1);

    // Scroll down and pause Follow -> zero refetch, loaded rows, gaps, and scrollTop preserved.
    const scroller = document.querySelector(".grid-scroll") as HTMLDivElement;
    scroller.style.overflow = "auto";
    scroller.scrollTop = 240;
    const countBeforePause = edgeRequests.length;
    const pinnedFrom = edgeRequests.at(-1)?.from;
    fireEvent.click(screen.getByRole("switch", { name: "Follow" }));
    await act(async () => {
      vi.advanceTimersByTime(600);
    });
    expect(edgeRequests).toHaveLength(countBeforePause);
    expect(scroller.scrollTop).toBe(240);
    expect(screen.getByText("live follow newest row")).toBeInTheDocument();
    expect(screen.getByText("Dropped log entries")).toBeInTheDocument();

    // Load more while paused continues from cursor p3 using the SAME pinned `from` bound.
    vi.advanceTimersByTime(60_000);
    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    expect(await screen.findByText("page 3 after pause")).toBeInTheDocument();
    expect(screen.getByText("page 3 out-of-window row")).toBeInTheDocument();
    expect(edgeRequests.at(-1)?.cursor).toBe("p3");
    expect(edgeRequests.at(-1)?.from).toBe(pinnedFrom);

    // Resuming Follow prunes out-of-window rows (r-stale) while keeping in-window history.
    fireEvent.click(screen.getByRole("switch", { name: "Follow" }));
    await waitFor(() => expect(screen.queryByText("page 3 out-of-window row")).not.toBeInTheDocument());
    expect(screen.getByText("page 3 after pause")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("switch", { name: "Follow" }));

    // Advance time 5 minutes, enter a new search -> fresh `from` recalculated and scrollTop resets to 0.
    const oldFrom = edgeRequests.at(-1)?.from;
    vi.advanceTimersByTime(5 * 60_000);
    fireEvent.change(screen.getByLabelText("Search logs"), { target: { value: "fresh-anchor" } });
    fireEvent.keyDown(screen.getByLabelText("Search logs"), { key: "Enter" });
    await waitFor(() => expect(edgeRequests.some((r) => r.q === "fresh-anchor")).toBe(true));
    const freshReq = edgeRequests.find((r) => r.q === "fresh-anchor")!;
    expect(freshReq.from).not.toBe(oldFrom);
    expect(scroller.scrollTop).toBe(0);

    // Switch to "Last 72 hours" -> sends 72h lower bound.
    await chooseOption("Log range", "Last 72 hours");
    await waitFor(() =>
      expect(
        edgeRequests.some(
          (r) => r.from !== null && Math.abs(Date.now() - Date.parse(r.from) - 72 * 3600_000) < 5_000,
        ),
      ).toBe(true),
    );

    // Switch to "All kept" -> omits both `from` and `to` on reads and exports, and surfaces >24h rows + undated removal gap.
    await chooseOption("Log range", "All kept");
    expect(await screen.findByText("retained 54h old entry")).toBeInTheDocument();
    expect(screen.getByText("Retention expiry")).toBeInTheDocument();
    const allKeptReq = edgeRequests.find((r) => r.from === null)!;
    expect(allKeptReq.to).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Download logs" }));
    await waitFor(() => expect(downloadSpy).toHaveBeenCalledTimes(1));
    expect(downloadSpy.mock.calls[0]?.[1]).toMatchObject({ from: undefined, process: "edge" });
  });

  it("debounces rapid search input, enforces the 256 Unicode character limit, clarifies module matching, and distinguishes 503 busy (#1177)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const queriesSent: Array<{ q: string | null; severity: string | null }> = [];
    let busy = false;

    setupDiagApi([
      { method: "GET", path: "/diagnostics/sources", body: [coreSource(), edgeSource("e-home", "Home gateway")] },
      {
        method: "GET",
        path: "/diagnostics/core",
        body: (c: Call) => {
          queriesSent.push({ q: c.query.get("q"), severity: c.query.get("severity") });
          return { items: [diagRow("c1", "2026-12-19T12:00:00Z", "matched core")], next_cursor: null, gap: null };
        },
      },
      {
        method: "GET",
        path: "/diagnostics/edges/e-home",
        refuses: true,
        body: (c: Call) => {
          queriesSent.push({ q: c.query.get("q"), severity: c.query.get("severity") });
          if (busy) {
            return reply(503, { error: { code: "busy", message: "diagnostics are being read from this edge already" } });
          }
          return { items: [diagRow("e1", "2026-12-19T12:00:00Z", "edge scan recovered")], next_cursor: null, gaps: [] };
        },
      },
    ]);

    // 1. Rapid keystrokes debounce into one request; Core placeholder mentions modules.
    const v1 = renderLive("/diagnostics");
    expect(await screen.findByText("matched core")).toBeInTheDocument();
    const searchInput = screen.getByLabelText("Search logs");
    expect(searchInput).toHaveAttribute("placeholder", expect.stringMatching(/module/i));
    queriesSent.length = 0;

    fireEvent.change(searchInput, { target: { value: "t" } });
    fireEvent.change(searchInput, { target: { value: "ti" } });
    fireEvent.change(searchInput, { target: { value: "timeout" } });
    expect(queriesSent).toEqual([]);
    // An Enter that ends an IME composition submits nothing: WebKit sends it as key code 229.
    for (const ime of [{ isComposing: true }, { isComposing: false, keyCode: 229 }]) {
      fireEvent.keyDown(searchInput, { key: "Enter", ...ime });
      expect(window.location.search).toBe("");
    }
    expect(queriesSent).toEqual([]);
    await act(async () => {
      vi.advanceTimersByTime(350);
    });
    await waitFor(() => expect(queriesSent).toEqual([{ q: "timeout", severity: null }]));

    // Changing a filter within the 300ms debounce window commits the typed draft atomically (one request, no drift).
    queriesSent.length = 0;
    fireEvent.change(searchInput, { target: { value: "upstream" } });
    await chooseFilter("Warn and above");
    await waitFor(() => expect(queriesSent).toEqual([{ q: "upstream", severity: "warn" }]));
    await act(async () => {
      vi.advanceTimersByTime(400);
    });
    expect(queriesSent).toEqual([{ q: "upstream", severity: "warn" }]);
    expect(searchInput).toHaveValue("upstream");
    await chooseFilter("All severities");

    // Clearing search commits immediately without waiting for debounce (and refetches once stale).
    queriesSent.length = 0;
    await act(async () => {
      vi.advanceTimersByTime(16_000);
    });
    fireEvent.change(searchInput, { target: { value: "" } });
    expect(window.location.search).toBe("");
    await waitFor(() => expect(queriesSent).toEqual([{ q: null, severity: null }]));

    // 256 Unicode emoji chars (512 UTF-16 code units, 256 Unicode scalar values) is allowed.
    const ok256 = "😀".repeat(256);
    fireEvent.change(searchInput, { target: { value: ok256 } });
    fireEvent.keyDown(searchInput, { key: "Enter" });
    await waitFor(() => expect(queriesSent.at(-1)?.q).toBe(ok256));
    expect(screen.queryByText("Search query too long")).not.toBeInTheDocument();

    // 257 Unicode chars shows local validation error, sends no fetch, and disables Download.
    queriesSent.length = 0;
    const tooLong257 = "😀".repeat(257);
    fireEvent.change(searchInput, { target: { value: tooLong257 } });
    expect(screen.getByText("Search query too long")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Download logs" })).toBeDisabled();
    await act(async () => {
      vi.advanceTimersByTime(400);
    });
    expect(queriesSent).toEqual([]);
    v1.unmount();

    // 2. Deep link over 256 chars explains locally without fetching.
    queriesSent.length = 0;
    const v2 = renderLive(`/diagnostics?q=${encodeURIComponent("a".repeat(260))}`);
    expect(await screen.findByText("Search query too long")).toBeInTheDocument();
    expect(queriesSent).toEqual([]);
    v2.unmount();

    // 3. Transient 503 busy is distinct from Source unavailable, keeps Available badge + Download, and recovers on Retry.
    busy = true;
    renderLive("/diagnostics?gateway=e-home");
    expect(await screen.findByText("Gateway diagnostics busy")).toBeInTheDocument();
    expect(screen.queryByText("Source unavailable")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Selected diagnostic scope")).toHaveTextContent(/Home gateway.*Available/i);
    expect(screen.getByRole("button", { name: "Download logs" })).toBeEnabled();

    busy = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("edge scan recovered")).toBeInTheDocument();
  });

  it("retries a failed diagnostics next page from the pagination footer without discarding loaded rows or gaps (#1178)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    focusManager.setFocused(true);
    const cursorsRequested: Array<string | null> = [];
    let failPage2 = true;
    let failPage3 = true;

    try {
      setupDiagApi([
        { method: "GET", path: "/diagnostics/sources", body: [coreSource(), edgeSource("e-home", "Home gateway")] },
        {
          method: "GET",
          path: "/diagnostics/edges/e-home",
          refuses: true,
          body: (c: Call) => {
            const cur = c.query.get("cursor");
            cursorsRequested.push(cur);
            if (cur === null) {
              return {
                items: [
                  diagRow("r3", "2026-12-19T12:03:00Z", "newest entry"),
                  diagRow("r2", "2026-12-19T12:02:00Z", "second entry"),
                ],
                next_cursor: "c2",
                gaps: ["removed"],
              };
            }
            if (cur === "c2") {
              if (failPage2) {
                return reply(500, { error: { code: "internal", message: "page 2 failed" } });
              }
              // Sparse empty page with a restart gap and cursor c3.
              return { items: [], next_cursor: "c3", gaps: ["restarted"] };
            }
            if (failPage3) {
              return reply(500, { error: { code: "internal", message: "page 3 failed" } });
            }
            return {
              items: [diagRow("r1", "2026-12-19T12:01:00Z", "oldest entry")],
              next_cursor: null,
              gaps: [],
            };
          },
        },
      ]);

      const view = renderLive("/diagnostics?gateway=e-home");
      expect(await screen.findByText("newest entry")).toBeInTheDocument();
      expect(screen.getByText("Retention expiry")).toBeInTheDocument();

      // Fail page 2 -> page 1 rows and gaps remain visible, error is in the footer, NOT top banner.
      fireEvent.click(screen.getByRole("button", { name: "Load more" }));
      const footer = document.querySelector("footer.live-pager") as HTMLElement;
      expect(await within(footer).findByText("Could not load older diagnostics")).toBeInTheDocument();
      expect(screen.getByText("newest entry")).toBeInTheDocument();
      expect(screen.getByText("second entry")).toBeInTheDocument();
      expect(screen.getByText("Retention expiry")).toBeInTheDocument();
      expect(screen.queryByText("Could not load diagnostics")).not.toBeInTheDocument();

      // TanStack focus refresh (visibility/focusManager) and Follow polling must not clobber failed page 2.
      cursorsRequested.length = 0;
      void view.qc.invalidateQueries({ queryKey: ["diagnostics"], refetchType: "none" });
      act(() => {
        focusManager.setFocused(false);
        focusManager.setFocused(true);
      });
      fireEvent.click(screen.getByRole("switch", { name: "Follow" }));
      expect(within(footer).getByText(/Live updates pause until this older page is retried/i)).toBeInTheDocument();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(11_000);
      });
      expect(cursorsRequested).toEqual([]);
      expect(within(footer).getByText("Could not load older diagnostics")).toBeInTheDocument();

      // Retrying from the footer requests exact cursor "c2" (never re-reading page 1).
      failPage2 = false;
      fireEvent.click(within(footer).getByRole("button", { name: "Retry" }));
      expect(await screen.findByText("Process restarted")).toBeInTheDocument();
      expect(cursorsRequested).toEqual(["c2"]);

      // Fail page 3 (with 2 pages loaded and Follow active) -> focus + Follow poll also preserve footer Retry.
      fireEvent.click(screen.getByRole("button", { name: "Load more" }));
      expect(await within(footer).findByText("Could not load older diagnostics")).toBeInTheDocument();
      cursorsRequested.length = 0;
      void view.qc.invalidateQueries({ queryKey: ["diagnostics"], refetchType: "none" });
      act(() => {
        focusManager.setFocused(false);
        focusManager.setFocused(true);
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(11_000);
      });
      expect(cursorsRequested).toEqual([]);
      expect(within(footer).getByText("Could not load older diagnostics")).toBeInTheDocument();

      // Retry page 3 from the footer -> requests exact cursor "c3", ordered [r3, r2, r1] with no duplicates.
      failPage3 = false;
      fireEvent.click(within(footer).getByRole("button", { name: "Retry" }));
      expect(await screen.findByText("oldest entry")).toBeInTheDocument();
      expect(cursorsRequested).toEqual(["c3"]);
      const rowTexts = Array.from(document.querySelectorAll(".log-lines tbody td:last-child")).map(
        (el) => el.textContent,
      );
      expect(rowTexts).toEqual(["newest entry", "second entry", "oldest entry"]);
    } finally {
      focusManager.setFocused(undefined);
    }
  });

  it("says that Follow waits while the browser is offline", async () => {
    setupDiagApi([
      { method: "GET", path: "/diagnostics/sources", body: [coreSource()] },
      { method: "GET", path: "/diagnostics/core", body: { items: [diagRow("r1", "2026-12-19T11:55:00Z", "first entry")], next_cursor: null, gap: null } },
    ]);
    window.history.replaceState(null, "", "/diagnostics");
    render(<LiveApp queryClient={makeQueryClient()} />);
    await screen.findByText("first entry");
    onlineManager.setOnline(false);
    try {
      fireEvent.click(screen.getByRole("switch", { name: "Follow" }));
      expect(await screen.findByText("Follow resumes when the browser is back online.")).toBeInTheDocument();
      expect(screen.getByText("first entry")).toBeInTheDocument();
    } finally {
      act(() => onlineManager.setOnline(true));
    }
    await waitFor(() => expect(screen.queryByText("Follow resumes when the browser is back online.")).toBeNull());
  });

  it.each([["one page", false], ["several pages", true]])("says when a Follow read stalls and goes on with the next, with %s loaded", async (_name, older) => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-12-19T12:00:00.000Z"));
    let stalled = false;
    let newest = "first entry";
    const signals: AbortSignal[] = [];
    setupDiagApi([
      { method: "GET", path: "/diagnostics/sources", body: [coreSource()] },
      {
        method: "GET",
        path: "/diagnostics/core",
        body: (c: Call) => {
          if (c.query.get("cursor") === "p2") return { items: [diagRow("r0", "2026-12-19T11:50:00Z", "older entry")], next_cursor: null, gap: null };
          const first = diagRow("r1", "2026-12-19T11:55:00Z", "first entry");
          const items = newest === "first entry" ? [first] : [diagRow("r2", "2026-12-19T11:59:00Z", newest), first];
          return { items, next_cursor: "p2", gap: null };
        },
      },
    ]);
    const answered = globalThis.fetch;
    vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      if (!stalled || !new URL(req.url).pathname.endsWith("/diagnostics/core")) return answered(input, init);
      signals.push(req.signal);
      return new Promise<Response>((_, reject) => {
        req.signal.addEventListener("abort", () => reject(new DOMException("The operation was aborted.", "AbortError")));
      });
    });
    window.history.replaceState(null, "", "/diagnostics");
    const qc = makeQueryClient();
    render(<LiveApp queryClient={qc} />);
    expect(await screen.findByText("first entry")).toBeInTheDocument();
    if (older) {
      fireEvent.click(screen.getByRole("button", { name: "Load more" }));
      expect(await screen.findByText("older entry")).toBeInTheDocument();
    }

    // A read from before Follow stalls too: Follow doesn't wait for it.
    stalled = true;
    void qc.refetchQueries({ queryKey: ["diagnostics"] });
    await waitFor(() => expect(signals).toHaveLength(1));
    fireEvent.click(screen.getByRole("switch", { name: "Follow" }));
    await waitFor(() => expect(signals[0]?.aborted).toBe(true));
    await act(() => vi.advanceTimersByTimeAsync(20_000));
    expect(signals).toHaveLength(2);
    expect(screen.queryByText("Could not load diagnostics")).toBeNull();
    await act(() => vi.advanceTimersByTimeAsync(11_000));
    expect(await screen.findByText(/did not finish answering within 30 seconds/)).toBeInTheDocument();
    expect(screen.getByText("first entry")).toBeInTheDocument();

    stalled = false;
    newest = "newest entry";
    await act(() => vi.advanceTimersByTimeAsync(40_000));
    expect(await screen.findByText("newest entry")).toBeInTheDocument();
    expect(screen.queryByText(/did not finish answering/)).toBeNull();
  });

  it("reads the loaded pages again before Load more reads the next page while a failed refresh stands (#1519)", async () => {
    focusManager.setFocused(true);
    const cursorsRequested: Array<string | null> = [];
    let failing = false;
    const allRows = [
      diagRow("r6", "2026-12-19T12:06:00Z", "entry six"),
      diagRow("r5", "2026-12-19T12:05:00Z", "entry five"),
      diagRow("r45", "2026-12-19T12:04:30Z", "inserted entry"),
      diagRow("r4", "2026-12-19T12:04:00Z", "entry four"),
      diagRow("r3", "2026-12-19T12:03:00Z", "entry three"),
      diagRow("r2", "2026-12-19T12:02:00Z", "entry two"),
      diagRow("r1", "2026-12-19T12:01:00Z", "entry one"),
    ];
    let stored = allRows.filter((r) => r.id !== "r45");

    try {
      setupDiagApi([
        { method: "GET", path: "/diagnostics/sources", body: [coreSource(), edgeSource("e-home", "Home gateway")] },
        {
          method: "GET",
          path: "/diagnostics/edges/e-home",
          refuses: true,
          body: (c: Call) => {
            const cur = c.query.get("cursor");
            cursorsRequested.push(cur);
            if (failing) return reply(500, { error: { code: "internal", message: "core unreachable" } });
            // Two rows a page, starting after the row the cursor names.
            const start = cur === null ? 0 : stored.findIndex((r) => r.id === cur) + 1;
            const items = stored.slice(start, start + 2);
            const next = start + 2 < stored.length ? (items.at(-1)?.id ?? null) : null;
            return { items, next_cursor: next, gaps: [] };
          },
        },
      ]);

      const view = renderLive("/diagnostics?gateway=e-home");
      const listState = () =>
        view.qc
          .getQueryCache()
          .findAll({ queryKey: ["diagnostics"] })
          .find((q) => q.meta?.pagedList === true)?.state;
      const rowTexts = () =>
        Array.from(document.querySelectorAll(".log-lines tbody td:last-child")).map((el) => el.textContent);

      // Two pages loaded.
      expect(await screen.findByText("entry six")).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Load more" }));
      expect(await screen.findByText("entry three")).toBeInTheDocument();
      expect(rowTexts()).toEqual(["entry six", "entry five", "entry four", "entry three"]);

      // A row lands inside the loaded range, and the read of the newest rows on focus fails.
      stored = allRows;
      failing = true;
      cursorsRequested.length = 0;
      void view.qc.invalidateQueries({ queryKey: ["diagnostics"], refetchType: "none" });
      act(() => {
        focusManager.setFocused(false);
        focusManager.setFocused(true);
      });
      expect(await screen.findByText("Could not load diagnostics")).toBeInTheDocument();
      expect(cursorsRequested).toEqual([null]);
      expect(rowTexts()).toEqual(["entry six", "entry five", "entry four", "entry three"]);

      // While Core still fails, Load more reads the loaded pages again, not the next page on its own:
      // the error and the loaded rows stay.
      const errorsBefore = listState()?.errorUpdateCount ?? 0;
      cursorsRequested.length = 0;
      fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
      await waitFor(() => {
        expect(listState()?.errorUpdateCount).toBe(errorsBefore + 1);
        expect(listState()?.fetchStatus).toBe("idle");
      });
      expect(cursorsRequested).toEqual([null]);
      expect(screen.getByText("Could not load diagnostics")).toBeInTheDocument();
      expect(rowTexts()).toEqual(["entry six", "entry five", "entry four", "entry three"]);

      // Once Core answers, Load more shows the inserted row; the next Load more reads the page after
      // the reloaded ones.
      failing = false;
      cursorsRequested.length = 0;
      fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
      expect(await screen.findByText("inserted entry")).toBeInTheDocument();
      expect(cursorsRequested).toEqual([null, "r5"]);
      expect(rowTexts()).toEqual(["entry six", "entry five", "inserted entry", "entry four"]);
      expect(screen.queryByText("Could not load diagnostics")).not.toBeInTheDocument();
      await waitFor(() => expect(listState()?.fetchStatus).toBe("idle"));
      cursorsRequested.length = 0;
      fireEvent.click(screen.getByRole("button", { name: "Load more" }));
      expect(await screen.findByText("entry two")).toBeInTheDocument();
      expect(cursorsRequested).toEqual(["r4"]);
      expect(rowTexts()).toEqual(["entry six", "entry five", "inserted entry", "entry four", "entry three", "entry two"]);
    } finally {
      focusManager.setFocused(undefined);
    }
  });

  it("cancels obsolete diagnostic exports, restores download feedback and sharing guidance, and recovers from busy export errors (#1179)", async () => {
    const signals: AbortSignal[] = [];
    let mode: "ok" | "hang" | "busy" = "ok";
    const downloadSpy = vi.spyOn(http, "download").mockImplementation(async (path, _q, fallback, opts) => {
      if (opts?.signal) signals.push(opts.signal);
      opts?.onProgress?.(512, 1024);
      if (mode === "busy") {
        throw new Error("another export of this edge's diagnostics is being made; try again in a moment");
      }
      if (mode === "hang") {
        await new Promise<void>((_resolve, reject) => {
          opts?.signal?.addEventListener("abort", () =>
            reject(new DOMException("The download was cancelled.", "AbortError")),
          );
        });
        return;
      }
      const name = path.includes("/core/") ? "picket-core-2026.txt" : (fallback ?? "edge.txt");
      opts?.onSaved?.({ name, bytes: 1024 });
    });

    setupDiagApi([
      { method: "GET", path: "/diagnostics/sources", body: [coreSource(), edgeSource("e-home", "Home gateway")] },
      { method: "GET", path: "/diagnostics/core", body: { items: [], next_cursor: null, gap: null } },
      { method: "GET", path: "/diagnostics/edges/e-home", body: { items: [], next_cursor: null, gaps: [] } },
    ]);

    const view = renderLive("/diagnostics");
    expect(await screen.findByText(/last 72 hours.*10 MiB.*review before sharing/i)).toBeInTheDocument();

    // 1. Successful Core download shows completion feedback.
    fireEvent.click(screen.getByRole("button", { name: "Download logs" }));
    expect(await screen.findByText("Export downloaded")).toBeInTheDocument();
    expect(screen.getByText(/Saved picket-core-2026\.txt \(1\.0 KiB\)/i)).toBeInTheDocument();

    // 2. Explicit Cancel aborts the request and shows no failure.
    mode = "hang";
    fireEvent.click(screen.getByRole("button", { name: "Download logs" }));
    expect(await screen.findByText("Preparing diagnostic export")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel download" }));
    expect(signals.at(-1)?.aborted).toBe(true);
    expect(screen.queryByText("Could not export logs")).not.toBeInTheDocument();
    expect(screen.queryByText("Preparing diagnostic export")).not.toBeInTheDocument();

    // 3. Changing a filter mid-export aborts it, and switching back does NOT resurrect a stuck "Preparing" state.
    await chooseFilter("Warn and above");
    fireEvent.click(screen.getByRole("button", { name: "Download logs" }));
    await screen.findByText("Preparing diagnostic export");
    const filterAbortSignal = signals.at(-1)!;
    await chooseFilter("Error only");
    await waitFor(() => expect(filterAbortSignal.aborted).toBe(true));
    expect(screen.queryByText("Preparing diagnostic export")).not.toBeInTheDocument();
    await chooseFilter("Warn and above");
    expect(screen.queryByText("Preparing diagnostic export")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Download logs" })).toBeEnabled();

    // 4. Switching source mid-export aborts the in-flight download.
    fireEvent.click(screen.getByRole("button", { name: "Download logs" }));
    await screen.findByText("Preparing diagnostic export");
    const switchedSignal = signals.at(-1)!;
    await chooseOption("Log source", "Home gateway");
    await waitFor(() => expect(switchedSignal.aborted).toBe(true));
    expect(screen.queryByText("Could not export logs")).not.toBeInTheDocument();

    // 5. Busy gateway export shows actionable error with Retry download, and retry succeeds.
    mode = "busy";
    fireEvent.click(screen.getByRole("button", { name: "Download logs" }));
    expect(await screen.findByText("Could not export logs")).toBeInTheDocument();
    mode = "ok";
    fireEvent.click(screen.getByRole("button", { name: "Retry download" }));
    expect(await screen.findByText("Export downloaded")).toBeInTheDocument();

    // 6. Unmounting mid-export aborts the in-flight request.
    mode = "hang";
    fireEvent.click(screen.getByRole("button", { name: "Download logs" }));
    await screen.findByText("Preparing diagnostic export");
    const unmountSignal = signals.at(-1)!;
    view.unmount();
    expect(unmountSignal.aborted).toBe(true);
    expect(downloadSpy.mock.calls.length).toBeGreaterThanOrEqual(6);
  });

  it("shows normal journal logging calmly without a warning, warns on real fallback/loss/unknown reasons, preserves multiline logs, and clarifies >= severity (#1181)", async () => {
    setupDiagApi([
      {
        method: "GET",
        path: "/diagnostics/sources",
        body: [
          coreSource(),
          edgeSource("e-normal", "Journal gateway", {
            diag_log: { destination: "journal", reason: "not_configured", lost: 0 },
          }),
          edgeSource("e-ssd", "SSD gateway", {
            diag_log: { destination: "ssd", reason: null, lost: 0 },
          }),
          edgeSource("e-fail", "Failing SSD gateway", {
            diag_log: { destination: "journal", reason: "write_error", lost: 0 },
          }),
          edgeSource("e-unknown", "Unknown reason gateway", {
            diag_log: { destination: "journal", reason: "mystery_reason", lost: 2 },
          }),
        ],
      },
      {
        method: "GET",
        path: "/diagnostics/edges/e-normal",
        body: {
          items: [
            diagRow("m1", "2026-12-19T12:00:00Z", "thread 'main' panicked:\nframe 1\u0007\nframe 2", "error"),
          ],
          next_cursor: null,
          gaps: [],
        },
      },
      { method: "GET", path: "/diagnostics/edges/e-ssd", body: { items: [], next_cursor: null, gaps: [] } },
      { method: "GET", path: "/diagnostics/edges/e-fail", body: { items: [], next_cursor: null, gaps: [] } },
      { method: "GET", path: "/diagnostics/edges/e-unknown", body: { items: [], next_cursor: null, gaps: [] } },
    ]);

    // 1. Normal journal logging (no SSD configured, 0 lost) shows calm inline text with NO warning banner.
    renderLive("/diagnostics?gateway=e-normal");
    await waitFor(() =>
      expect(screen.getByLabelText("Selected diagnostic scope")).toHaveTextContent(
        /In the system journal: no SSD is configured/i,
      ),
    );
    expect(screen.queryByText("Gateway diagnostic storage notice")).not.toBeInTheDocument();

    // Multiline message keeps line breaks while escaping control characters (\x07).
    await waitFor(() => expect(document.querySelector(".log-lines tbody td:last-child")).not.toBeNull());
    const msgCell = document.querySelector(".log-lines tbody td:last-child") as HTMLElement;
    expect(msgCell.textContent).toBe("thread 'main' panicked:\nframe 1\\x07\nframe 2");

    // The severities say that each takes the worse ones too.
    fireEvent.click(screen.getByRole("button", { name: "Filter" }));
    expect(within(screen.getByRole("group", { name: "Filter by severity" })).getAllByRole("button").map((b) => b.textContent.trim())).toEqual([
      "All severities",
      "Error only",
      "Warn and above",
      "Info and above",
      "Debug and above",
      "Trace and above",
    ]);

    // 2. SSD destination shows calm inline text without warning.
    await chooseOption("Log source", "SSD gateway");
    await waitFor(() =>
      expect(screen.getByLabelText("Selected diagnostic scope")).toHaveTextContent(/On its SSD/i),
    );
    expect(screen.queryByText("Gateway diagnostic storage notice")).not.toBeInTheDocument();

    // 3. Real SSD write failure shows warning notice with human-readable label (not raw "write_error").
    await chooseOption("Log source", "Failing SSD gateway");
    expect(await screen.findByText("Gateway diagnostic storage notice")).toBeInTheDocument();
    expect(screen.getByText(/writes to the SSD fail/i)).toBeInTheDocument();

    // 4. Unknown reason + lost lines shows warning notice with loss count.
    await chooseOption("Log source", "Unknown reason gateway");
    expect(await screen.findByText(/2 lines lost since it started/i)).toBeInTheDocument();
  });

  it("filters Core's lines by component, in the address, the request and the export", async () => {
    const line = (id: string, text: string, more: Record<string, unknown>) => diagRow(id, "2026-12-19T12:00:00Z", text, "info", more);
    const { calls } = mockApi([
      { path: "/diagnostics/sources", body: [coreSource()] },
      { path: "/plugins", body: { max_size: 1, items: [{ module: "name_reputation", name: "Example reputation", kind: "lookup", version: "1", file_name: "f", size: 1, uploaded_at: "2026-12-01T00:00:00Z", waiting: null, removed: false, built_in: null, set_aside: false, providers: [], process: null }] } },
      {
        path: "/diagnostics/core",
        body: {
          items: [
            line("p1", "a call failed", { target: "", area: "plugin", plugin: "example_list" }),
            line("c1", "a check", { target: "picket_core::feeds::check", area: "feeds", plugin: null }),
          ],
          next_cursor: null,
          gap: null,
        },
      },
    ]);
    // A plugin that isn't there any more, and a component that this version doesn't know.
    renderLive("/diagnostics?component=plugin%3Aexample_list,unheard_of");
    expect(await screen.findByText("a call failed")).toBeInTheDocument();
    const asked = () => calls.filter((c) => c.path === "/diagnostics/core").at(-1)?.query.get("component");
    expect(asked()).toBe("plugin:example_list");
    expect(screen.getByRole("button", { name: "Clear component filter example_list · plugin" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Filter" }));
    // By its name, for one that has one.
    expect(await screen.findByRole("button", { name: "Example reputation · plugin" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Lookups" }));
    await waitFor(() => expect(asked()).toBe("plugin:example_list,lookups"));
    expect(decodeURIComponent(window.location.search)).toContain("component=plugin:example_list,lookups");

    const save = vi.spyOn(http, "download").mockResolvedValue(undefined);
    fireEvent.click(screen.getByRole("button", { name: "Download logs" }));
    await waitFor(() => expect(save.mock.calls[0]?.[1]).toMatchObject({ component: "plugin:example_list,lookups" }));
  });

  it("narrows a gateway's log by severity and process in the Filter panel, with a tag for each", async () => {
    const { calls } = mockApi([
      { path: "/diagnostics/sources", body: [coreSource(), edgeSource("gw-1", "Home gateway")] },
      { path: "/diagnostics/edges/gw-1", body: { items: [], next_cursor: null, gap: null } },
    ]);
    renderLive("/diagnostics?gateway=gw-1");
    const asked = () => {
      const query = calls.filter((c) => c.path === "/diagnostics/edges/gw-1").at(-1)?.query;
      return [query?.get("severity"), query?.get("process")];
    };
    await waitFor(() => expect(asked()).toEqual([null, "edge"]));

    fireEvent.click(screen.getByRole("button", { name: "Filter" }));
    fireEvent.click(await screen.findByRole("button", { name: "Process" }));
    // A log is that of one process, so there is no choice of all.
    const processes = within(screen.getByRole("group", { name: "Filter by process" })).getAllByRole("button");
    expect(processes.map((b) => b.textContent.trim())).toEqual(["Edge", "Helper", "Updater"]);
    expect(processes[0]).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(screen.getByRole("button", { name: "Filter" }));

    await chooseFilter("Updater", "Process");
    await chooseFilter("Warn and above", "Severity");
    await waitFor(() => expect(asked()).toEqual(["warn", "updater"]));

    fireEvent.click(screen.getByRole("button", { name: "Clear process filter Updater" }));
    await waitFor(() => expect(asked()).toEqual(["warn", "edge"]));
    fireEvent.click(screen.getByRole("button", { name: "Clear severity filter Warn and above" }));
    await waitFor(() => expect(window.location.search).toBe("?gateway=gw-1"));
    expect(screen.queryByRole("button", { name: /^Clear .* filter/ })).not.toBeInTheDocument();
  });
});

it("offers a way on from an empty log: without the filters, or with all entries that are kept", async () => {
  setupDiagApi([
    { method: "GET", path: "/diagnostics/sources", body: [coreSource()] },
    { method: "GET", path: "/diagnostics/core", body: { items: [], next_cursor: null, gap: null } },
  ]);
  renderLive("/diagnostics?window=1h&severity=error&component=feeds");
  fireEvent.change(await screen.findByRole("searchbox"), { target: { value: "nothing" } });
  await waitFor(() => expect(window.location.search).toContain("q=nothing"));
  const search = () => window.location.search;
  fireEvent.click(await screen.findByRole("button", { name: "Show all kept entries" }));
  await waitFor(() => expect(search()).toContain("window=all"));
  expect(screen.queryByRole("button", { name: "Show all kept entries" })).not.toBeInTheDocument();

  fireEvent.click(await screen.findByRole("button", { name: "Clear filters" }));
  await waitFor(() => expect(search()).toBe("?window=all"));
  expect(screen.getByRole("searchbox")).toHaveValue("");
  expect(await screen.findByText("No matching log entries.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Clear filters" })).not.toBeInTheDocument();
});
