import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { qk } from "@/api/queries/keys";
import { alertFrame } from "@/test/events";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { openSocket, reconnect, socket } from "@/test/sockets";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

describe("live Core writes, conflicts, dataset replacement, activation alerts, and routes", () => {
  it("relies on Core 422 validation for session limits, uses view.stored for reset, handles 409 conflict & overwrite errors, and confirms once", async () => {
    let settingsVersion = "v1";
    let idle = "1h";
    let lifetime = "12h";
    let stored: string[] = [];
    let failOverwrite = false;

    const api = mockApi([
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => ({
          version: settingsVersion,
          stored,
          release_keys: ["RWSamplePublicKey0001"],
          settings: {
            web: { port: 8443, session_idle: idle, session_lifetime: lifetime, names: ["picket.home.arpa"] },
            downloads: { port: 8444 },
            edge_api: { port: 8445 },
            edge_dns: { name: "dns.home.arpa" },
          },
          lanca: { zones: ["home.arpa"], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
        }),
      },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: (c: Call) => {
          const web = (c.body as { web?: { session_idle?: string | null; session_lifetime?: string | null } }).web;
          if (web?.session_idle === "2h") {
            return reply(422, {
              error: {
                code: "invalid",
                message: "invalid settings",
                issues: [
                  {
                    severity: "error",
                    entity: "settings",
                    id: "web.session_lifetime",
                    code: "bad_setting",
                    message: "must be at least web.session_idle and at most 30d",
                  },
                ],
              },
            });
          }
          const base = c.query.get("base_version");
          if (base !== null && base !== settingsVersion) {
            return reply(409, {
              error: { code: "settings_changed", message: "settings changed elsewhere" },
            });
          }
          if (base === null && failOverwrite) {
            return reply(503, {
              error: { code: "unavailable", message: "core database busy" },
            });
          }
          if (web && "session_idle" in web) {
            if (web.session_idle === null) {
              idle = "1h";
              stored = stored.filter((k) => k !== "web.session_idle");
            } else if (typeof web.session_idle === "string") {
              idle = web.session_idle;
              if (!stored.includes("web.session_idle")) stored = [...stored, "web.session_idle"];
            }
          }
          if (web && "session_lifetime" in web) {
            if (web.session_lifetime === null) {
              lifetime = "12h";
              stored = stored.filter((k) => k !== "web.session_lifetime");
            } else if (typeof web.session_lifetime === "string") {
              lifetime = web.session_lifetime;
              if (!stored.includes("web.session_lifetime")) stored = [...stored, "web.session_lifetime"];
            }
          }
          settingsVersion = "v3";
          return {
            version: settingsVersion,
            stored,
            release_keys: ["RWSamplePublicKey0001"],
            settings: {
              web: { port: 8443, session_idle: idle, session_lifetime: lifetime, names: ["picket.home.arpa"] },
              downloads: { port: 8444 },
              edge_api: { port: 8445 },
              edge_dns: { name: "dns.home.arpa" },
            },
            lanca: { zones: ["home.arpa"], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
          };
        },
      },
    ]);

    renderLive("/administration");
    await screen.findByRole("heading", { name: "Administration" });
    const idleInput = await screen.findByLabelText("Idle timeout");
    expect((idleInput as HTMLInputElement).value).toBe("1h");

    // Validation from Core's 422 response is mapped to the inline .field-error.
    fireEvent.change(idleInput, { target: { value: "2h" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const inlineError = document.querySelector(".field-error");
      expect(inlineError?.textContent).toMatch(/must be at least web\.session_idle/i);
    });

    // Simulate another admin changing settings on Core -> 409 settings_changed conflict.
    settingsVersion = "v2";
    fireEvent.change(idleInput, { target: { value: "90m" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Settings changed elsewhere")).toBeInTheDocument();

    // Failed overwrite surfaces the error instead of swallowing it.
    failOverwrite = true;
    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    expect(await screen.findByText(/core database busy/i)).toBeInTheDocument();

    // Trigger another conflict, then succeed with overwrite -> single confirmation toast.
    settingsVersion = "v2b";
    failOverwrite = false;
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Settings changed elsewhere")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(idle).toBe("90m");

    // Resetting a stored override sends null explicitly (driven by view.stored, not a hardcoded default).
    fireEvent.click(await screen.findByRole("button", { name: "Reset Idle timeout to default" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(idle).toBe("1h");
    const lastPut = api.calls.filter((c) => c.method === "PUT" && c.path === "/settings").at(-1);
    expect(lastPut?.body).toEqual({ web: { session_idle: null } });
  });

  it("shows delayed activation failure details (cause, gateway, resource, logs) and auto-resolves on WS alert event", async () => {
    let alertState: "open" | "resolved" = "open";
    let alertHistory = [{ at: "2026-11-24T01:00:00Z", change: "raised", detail: null }];

    const makeAlert = () => ({
      id: 42,
      kind: "edge_activation_failed",
      dedupe_key: "edge_activation_failed:e-home:bundle:block-common",
      title: "Home gateway failed to activate block-common",
      type: "operational",
      area: "health",
      severity: "warning",
      edge: "e-home",
      bundle: "block-common",
      feed: null,
      feed_provider: null,
      first_seen: "2026-11-24T01:00:00Z",
      last_seen: "2026-11-24T01:02:00Z",
      count: 2,
      state: alertState,
      resolved_by_hand: false,
      details: {
        edge: "e-home",
        target: { bundle: "block-common", head: "abcdef1234567890abcdef1234567890" },
        part: "shards/0",
        stage: "verify",
        reason: "bundle shard checksum mismatch",
        dns_ends: "2026-11-25T00:58:00Z",
      },
    });

    mockApi([
      {
        method: "GET",
        path: "/alerts",
        body: (c: Call) => {
          const a = makeAlert();
          const wantState = c.query.get("state");
          const items = !wantState || wantState === a.state ? [a] : [];
          return { items, next_cursor: null };
        },
      },
      {
        method: "GET",
        path: "/alerts/42",
        body: () => ({
          alert: makeAlert(),
          history: alertHistory,
          history_dropped: 0,
        }),
      },
      { method: "GET", path: "/bundles", body: { items: [{ id: "block-common", name: "Block common" }], next_cursor: null } },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              status: { edge: "e-home", online: true, last_seen: "2026-11-24T01:05:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/edges/e-home/status",
        body: {
          edge: "e-home",
          name: "Home gateway",
          online: true,
          last_seen: "2026-11-24T01:05:00Z",
          alert_after_s: 120,
          conditions: [],
          requests: [],
          named: [],
          release_state: { next: "none", running: "0.2.0", offered: "0.2.0" },
          external_health: [
            {
              name: "picket-unifi-guard",
              status: "ok",
              version: "0.2.0",
              summary: "guard check passed",
              checked_at_unix: 1700000000,
              max_age_secs: 1800,
            },
          ],
          ap_guard: {
            "02:00:00:00:00:53": {
              state: "deployed",
              version: "0.2.0",
              blake3: "11".repeat(32),
              at: "2026-11-24T01:04:00Z",
              error: null,
            },
          },
          activation: {
            state: "retrying",
            target: "cfg-1234567890abcdef",
            failure: {
              component: "bundle",
              id: "block-common",
              stage: "verify",
              part: "shards/0",
              reason: "bundle shard checksum mismatch",
              head: "abcdef1234567890",
              attempts: 2,
            },
          },
        },
      },
      {
        method: "GET",
        path: "/diagnostics/edges/e-home",
        body: {
          items: [
            { id: "d1", at: "2026-11-24T01:02:00Z", severity: "error", text: "bundle shard checksum mismatch" },
          ],
          next_cursor: null,
          gaps: [],
        },
      },
    ]);

    renderLive("/alerts/42");
    await screen.findByRole("heading", { name: "Alerts" });
    openSocket();

    // Cause (stage, part, reason), gateway, resource, and logs are all visible and linked.
    expect(await screen.findByText("bundle shard checksum mismatch")).toBeInTheDocument();
    expect(screen.getByText("verify")).toBeInTheDocument();
    expect(screen.getByText("shards/0")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /Block common.*Bundle/ })).toHaveAttribute("href", "/bundles/block-common");
    expect(screen.getByText("Resource").closest("div")).toHaveTextContent(/Bundle · Block common/);
    expect(screen.getByText("DNS on UniFi networks stops")).toBeInTheDocument();

    // Gateway confirmed activation -> Core resolves alert and emits WS alert frame.
    alertState = "resolved";
    alertHistory = [
      { at: "2026-11-24T01:00:00Z", change: "raised", detail: null },
      { at: "2026-11-24T01:04:00Z", change: "resolved", detail: null },
    ];
    act(() => {
      socket().emit(alertFrame([{ id: 42, kind: "edge_activation_failed", state: "resolved", count: 2 }]));
    });

    expect(await screen.findByText("Cleared automatically")).toBeInTheDocument();
    expect(screen.queryByText("DNS on UniFi networks stops")).not.toBeInTheDocument();
    expect(
      screen.getByText(/ran this version or its replacement.*Core resolved this alert automatically/i),
    ).toBeInTheDocument();

    // Navigating to the linked gateway shows live activation failure, guard health, and AP rollout details.
    fireEvent.click(screen.getByRole("link", { name: /Home gateway.*Gateway · Online/i }));
    expect(await screen.findByRole("heading", { name: "UniFi Devices" })).toBeInTheDocument();
    expect(await screen.findByText(/retrying/i)).toBeInTheDocument();
    expect(screen.getByText("picket-unifi-guard")).toBeInTheDocument();
    expect(screen.getByText(/guard check passed/i)).toBeInTheDocument();
    expect(screen.getByText("02:00:00:00:00:53")).toBeInTheDocument();
    expect(screen.getByText("deployed")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: "View logs" }));
    expect(await screen.findByRole("heading", { name: "Diagnostics" })).toBeInTheDocument();
    expect(await screen.findByText("bundle shard checksum mismatch")).toBeInTheDocument();
  });

  it("surfaces dataset replacement and Core updates across WebSocket reconnects", async () => {
    let dataset = "d-0001";
    let version = "0.2.0";

    mockApi([
      {
        method: "GET",
        path: "/identity",
        body: () => ({
          instance_id: "inst-1",
          fingerprint: "SHA256:core",
          dataset,
          version,
          lanca_zones: ["home.arpa"],
          services: { downloads: "", root: "", downloads_http: null, metrics: null },
        }),
      },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    const { qc } = renderLive("/overview");
    await screen.findByRole("heading", { name: "Overview", level: 1 });
    openSocket();
    // The first socket open rereads the startup identity. Only the reconnect should see the replacement.
    await waitFor(() => expect(qc.getQueryState(qk.identity)?.dataUpdateCount).toBeGreaterThan(1));
    expect(qc.getQueryData(qk.identity)).toMatchObject({ dataset, version });

    await reconnect(() => {
      dataset = "d-0002";
      version = "0.3.0";
    });

    expect(await screen.findByText("Core data replaced")).toBeInTheDocument();
    expect(await screen.findByText(/Picket Core updated to v0\.3\.0/)).toBeInTheDocument();
  });

  it("renders failed reads with Retry, keeps unconnected pages honest, and shows Not Found for unknown routes", async () => {
    let failAlerts = true;
    mockApi([
      {
        method: "GET",
        path: "/alerts",
        refuses: true,
        body: () =>
          failAlerts
            ? reply(500, { error: { code: "internal", message: "database locked" } })
            : { items: [], next_cursor: null },
      },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/alerts");
    expect(await screen.findByText("Could not load alerts")).toBeInTheDocument();
    expect(screen.getByText(/database locked/i)).toBeInTheDocument();
    // Never substitutes demo alerts on error.
    expect(screen.queryByText(/Family tablet/i)).not.toBeInTheDocument();

    failAlerts = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("No open alerts.")).toBeInTheDocument();

    // Connected Forward zones route renders live page (no unavailable placeholder).
    window.history.pushState(null, "", "/forward-zones");
    act(() => {
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    expect(await screen.findByRole("heading", { name: "Forward zones", level: 1 })).toBeInTheDocument();
    expect(screen.queryByText("Forward zones is not connected yet")).not.toBeInTheDocument();

    // Unknown route shows Page not found.
    window.history.pushState(null, "", "/does-not-exist");
    act(() => {
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    expect(await screen.findByRole("heading", { name: "Page not found", level: 1 })).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText(/\/does-not-exist/)).toBeInTheDocument());
  });

  it("paginates alerts via Load more and resolves, reopens, and deletes alerts against real endpoints", async () => {
    let resolved = false;
    let deleted = false;
    const makeRow = (id: number, title: string, state: "open" | "resolved", byHand: boolean) => ({
      id,
      kind: "edge_offline",
      dedupe_key: `edge_offline:e-${id}`,
      title,
      type: "operational",
      area: "health",
      severity: "critical",
      edge: `e-${id}`,
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-11-24T01:00:00Z",
      last_seen: "2026-11-24T01:05:00Z",
      count: 1,
      state,
      resolved_by_hand: byHand,
      details: {},
    });

    const api = mockApi([
      {
        method: "GET",
        path: "/alerts",
        body: (c: Call) => {
          if (c.query.get("cursor") === "page2") {
            return { items: [makeRow(2, "Older gateway offline", "open", false)], next_cursor: null };
          }
          const first = deleted ? [] : [makeRow(1, "Primary gateway offline", resolved ? "resolved" : "open", resolved)];
          return { items: first, next_cursor: "page2" };
        },
      },
      {
        method: "GET",
        path: "/alerts/1",
        body: () => ({
          alert: makeRow(1, "Primary gateway offline", resolved ? "resolved" : "open", resolved),
          history: [{ at: "2026-11-24T01:00:00Z", change: "raised", detail: null }],
          history_dropped: 0,
        }),
      },
      {
        method: "POST",
        path: "/alerts/1/resolve",
        status: 204,
        body: () => {
          resolved = true;
          return undefined;
        },
      },
      {
        method: "POST",
        path: "/alerts/1/reopen",
        status: 204,
        body: () => {
          resolved = false;
          return undefined;
        },
      },
      {
        method: "DELETE",
        path: "/alerts/1",
        status: 204,
        body: () => {
          deleted = true;
          return undefined;
        },
      },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/alerts");
    expect(await screen.findByText("Primary gateway offline")).toBeInTheDocument();
    expect(screen.queryByText("Older gateway offline")).not.toBeInTheDocument();

    // Load next cursor page.
    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    expect(await screen.findByText("Older gateway offline")).toBeInTheDocument();

    // Open alert #1, Resolve -> Reopen -> Delete.
    fireEvent.click(screen.getByRole("link", { name: /Primary gateway offline/i }));
    fireEvent.click(await screen.findByRole("button", { name: "Resolve" }));
    expect(await screen.findByText("Alert resolved")).toBeInTheDocument();

    fireEvent.click(await screen.findByRole("button", { name: "Reopen" }));
    expect(await screen.findByText("Alert reopened")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    fireEvent.click(await screen.findByRole("button", { name: "Delete alert" }));
    expect(await screen.findByText("Alert deleted")).toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "DELETE" && c.path === "/alerts/1")).toBe(true);
  });

  it("shows honest load errors in bundle/lookup inspectors instead of not-found, and exports edge diagnostics from Core", async () => {
    let failBundles = true;
    const api = mockApi([
      {
        method: "GET",
        path: "/bundles",
        refuses: true,
        body: () =>
          failBundles
            ? reply(503, { error: { code: "unavailable", message: "bundle store busy" } })
            : { items: [], next_cursor: null },
      },
      { method: "GET", path: "/bundle-status", body: [] },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              status: { edge: "e-home", online: true, last_seen: "2026-11-24T01:05:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/diagnostics/edges/e-home",
        body: { items: [], next_cursor: null, gaps: [] },
      },
      {
        method: "GET",
        path: "/diagnostics/edges/e-home/export",
        refuses: true,
        body: () => reply(503, { error: { code: "busy", message: "edge export in progress" } }),
      },
    ]);

    renderLive("/bundles/block-common");
    expect(await screen.findByText("Could not load bundle")).toBeInTheDocument();
    expect(screen.queryByText("Bundle not found")).not.toBeInTheDocument();

    failBundles = false;
    fireEvent.click(screen.getAllByRole("button", { name: "Retry" })[0]!);
    expect(await screen.findByText("Bundle not found")).toBeInTheDocument();

    // Gateway diagnostics export hits Core's /diagnostics/edges/{id}/export endpoint.
    window.history.pushState(null, "", "/diagnostics?gateway=e-home");
    act(() => {
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    await screen.findByRole("heading", { name: "Diagnostics" });
    fireEvent.click(await screen.findByRole("button", { name: "Download logs" }));
    expect(await screen.findByText("Could not export logs")).toBeInTheDocument();
    expect(screen.getByText(/edge export in progress/i)).toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "GET" && c.path === "/diagnostics/edges/e-home/export")).toBe(true);
  });

  it("pins settings base_version across background refreshes and prompts before browser Back discards drafts", async () => {
    let settingsVersion = "v1";
    let lifetime = "12h";
    const api = mockApi([
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => ({
          version: settingsVersion,
          stored: [],
          release_keys: [],
          settings: {
            web: { port: 8443, session_idle: "1h", session_lifetime: lifetime, names: [] },
            downloads: { port: 8444 },
            edge_api: { port: 8445 },
          },
          lanca: { zones: [], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
        }),
      },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: (c: Call) => {
          if (c.query.get("base_version") !== settingsVersion) {
            return reply(409, { error: { code: "settings_changed", message: "changed while editing" } });
          }
          return reply(200, {
            version: "v3",
            stored: ["web.session_idle"],
            release_keys: [],
            settings: {
              web: { port: 8443, session_idle: "90m", session_lifetime: lifetime, names: [] },
              downloads: { port: 8444 },
              edge_api: { port: 8445 },
            },
            lanca: { zones: [], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
          });
        },
      },
    ]);

    const { qc } = renderLive("/administration");
    const idleInput = await screen.findByLabelText("Idle timeout");
    fireEvent.change(idleInput, { target: { value: "90m" } });

    // Background refresh brings v2 while user is editing v1.
    settingsVersion = "v2";
    lifetime = "6h";
    await act(async () => {
      await qc.refetchQueries({ queryKey: qk.settings, exact: true });
    });
    await waitFor(() =>
      expect(screen.getByLabelText<HTMLInputElement>("Maximum session").value).toBe("6h"),
    );

    // Apply must still send base_version=v1 so Core refuses instead of silently overwriting v2.
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Settings changed elsewhere")).toBeInTheDocument();
    const putCall = api.calls.find((c) => c.method === "PUT" && c.path === "/settings");
    expect(putCall?.query.get("base_version")).toBe("v1");

    // Browser Back while draft is unsaved prompts confirm and stays when cancelled.
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(false);
    const goSpy = vi.spyOn(window.history, "go").mockImplementation(() => {});
    window.history.replaceState({ picketIndex: 0 }, "", "/overview");
    act(() => {
      window.dispatchEvent(new PopStateEvent("popstate", { state: { picketIndex: -1 } }));
    });
    expect(confirmSpy).toHaveBeenCalledWith("Discard unsaved changes?");
    expect(goSpy).toHaveBeenCalledWith(1);
    expect(screen.getByRole("heading", { name: "Administration" })).toBeInTheDocument();

    confirmSpy.mockReturnValue(true);
    act(() => {
      window.dispatchEvent(new PopStateEvent("popstate", { state: { picketIndex: -1 } }));
    });
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();
  });

  it("distinguishes manual and automatic resolutions and manual reopens in alert history", async () => {
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/7",
        body: {
          alert: {
            id: 7,
            kind: "edge_offline",
            dedupe_key: "edge_offline:e-1",
            title: "Gateway offline",
            type: "operational",
            area: "health",
            severity: "warning",
            edge: null,
            bundle: null,
            feed: null,
            feed_provider: null,
            first_seen: "2026-11-24T01:00:00Z",
            last_seen: "2026-11-24T01:10:00Z",
            count: 2,
            state: "open",
            resolved_by_hand: false,
            details: {},
          },
          history: [
            { at: "2026-11-24T01:00:00Z", change: "raised", detail: null },
            { at: "2026-11-24T01:02:00Z", change: "resolved", detail: { by: "hand" } },
            { at: "2026-11-24T01:03:00Z", change: "reopened_by_hand", detail: null },
            { at: "2026-11-24T01:05:00Z", change: "resolved", detail: null },
            { at: "2026-11-24T01:08:00Z", change: "reopened", detail: null },
            { at: "2026-11-24T01:10:00Z", change: "repeated", detail: null },
          ],
          history_dropped: 0,
        },
      },
    ]);

    renderLive("/alerts/7/history");
    expect(await screen.findByText("Resolved by hand")).toBeInTheDocument();
    expect(screen.getByText("Reopened by hand")).toBeInTheDocument();
    expect(screen.getByText("Cleared automatically")).toBeInTheDocument();
    expect(screen.getByText("Reopened")).toBeInTheDocument();
    expect(screen.getByText("Alert opened")).toBeInTheDocument();
    expect(screen.getByText("Detected again")).toBeInTheDocument();
  });

  it("does not fetch diagnostics for an offline gateway", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-offline",
              name: "Cabin gateway",
              status: { edge: "e-offline", online: false, last_seen: "2026-11-24T01:00:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/diagnostics?gateway=e-offline");
    expect(await screen.findByText(/Gateway logs are unavailable while disconnected/i)).toBeInTheDocument();
    expect(api.calls.some((c) => c.path === "/diagnostics/edges/e-offline")).toBe(false);
  });

  it("syncs live alert search and filters to the URL, matches alert IDs, and keeps table timestamps inline", async () => {
    const alerts = [
      {
        id: 101,
        kind: "edge_offline",
        dedupe_key: "edge_offline:e-1",
        title: "Cabin gateway offline",
        type: "operational",
        area: "health",
        severity: "warning",
        edge: "e-1",
        bundle: null,
        feed: null,
        feed_provider: null,
        first_seen: "2026-11-24T01:00:00Z",
        last_seen: "2026-11-24T01:10:00Z",
        count: 1,
        state: "resolved",
        resolved_by_hand: true,
        details: {},
      },
      {
        id: 202,
        kind: "feed_held",
        dedupe_key: "feed_held:f-1",
        title: "Partner threat list held",
        type: "operational",
        area: "lists",
        severity: "critical",
        edge: null,
        bundle: null,
        feed: "f-1",
        feed_provider: null,
        first_seen: "2026-11-24T02:00:00Z",
        last_seen: "2026-11-24T02:05:00Z",
        count: 1,
        state: "open",
        resolved_by_hand: false,
        details: {},
      },
    ];
    mockApi([
      {
        method: "GET",
        path: "/alerts",
        body: (req: Call) => {
          const state = req.query.get("state");
          const filtered = state ? alerts.filter((a) => a.state === state) : alerts;
          return { items: filtered, next_cursor: null };
        },
      },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/101",
        body: { alert: alerts[0], history: [], history_dropped: 0 },
      },
    ]);

    renderLive("/alerts?q=101&state=resolved");
    expect(await screen.findByText("Cabin gateway offline")).toBeInTheDocument();
    expect(screen.queryByText("Partner threat list held")).not.toBeInTheDocument();
    // Table cells keep timestamps inline without adding per-cell tab stops.
    expect(document.querySelectorAll("tbody .time-trigger")).toHaveLength(0);

    // Row link preserves active search and filters for middle-click/new-tab navigation.
    const rowLink = screen.getByRole("link", { name: /Cabin gateway offline/ });
    expect(rowLink).toHaveAttribute("href", "/alerts/101?q=101&state=resolved");
    fireEvent.click(rowLink);
    expect(await screen.findByText("Alert summary")).toBeInTheDocument();
    expect(document.querySelectorAll(".inspector .time-trigger").length).toBeGreaterThan(0);

    // Closing the inspector preserves active search and filters in the URL.
    fireEvent.click(screen.getByRole("button", { name: "Close details" }));
    await waitFor(() => expect(window.location.pathname + window.location.search).toBe("/alerts?q=101&state=resolved"));
  });

  it("shows details.last_error in operational alert summaries", async () => {
    const mispAlert = {
      id: 303,
      kind: "feed_provider_down",
      dedupe_key: "feed_provider_down:misp",
      title: "Feed provider MISP: every check has failed for an hour",
      type: "operational",
      area: "health",
      severity: "warning",
      edge: null,
      bundle: null,
      feed: null,
      feed_provider: "misp",
      first_seen: "2026-11-24T01:00:00Z",
      last_seen: "2026-11-24T02:00:00Z",
      count: 1,
      state: "open",
      resolved_by_hand: false,
      details: {
        since: "2026-11-24T01:00:00Z",
        last_error:
          "the MISP server refused the request (HTTP 403): It is not possible to use this Auth key from your IP address\nline2",
      },
    };
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [mispAlert], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/303",
        body: { alert: mispAlert, history: [], history_dropped: 0 },
      },
    ]);

    renderLive("/alerts/303");
    expect(await screen.findByText("Last error")).toBeInTheDocument();
    expect(
      screen.getByText(
        "the MISP server refused the request (HTTP 403): It is not possible to use this Auth key from your IP address\\nline2",
      ),
    ).toBeInTheDocument();
  });

  it("names the files a feed provider can't read", async () => {
    const filesAlert = {
      id: 304,
      kind: "feed_files_failing",
      dedupe_key: "feed_files_failing:lists",
      title: "Feed provider Lists: 3 selected files can't be read",
      type: "operational",
      area: "health",
      severity: "warning",
      edge: null,
      bundle: null,
      feed: null,
      feed_provider: "lists",
      first_seen: "2026-11-24T01:00:00Z",
      last_seen: "2026-11-24T02:00:00Z",
      count: 1,
      state: "open",
      resolved_by_hand: false,
      details: { since: "2026-11-24T01:00:00Z", last_error: "HTTP 502", files: ["a.txt", "b.txt"], count: 3 },
    };
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [filesAlert], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts/304", body: { alert: filesAlert, history: [], history_dropped: 0 } },
    ]);

    renderLive("/alerts/304");
    expect(await screen.findByText("a.txt, b.txt and 1 more")).toBeInTheDocument();
  });

  it("links details.provider as a Lookup provider only for lookup-provider alerts, not feed alerts", async () => {
    const makeAlert = (overrides: {
      id: number;
      kind: string;
      dedupe_key: string;
      title: string;
      area: "health" | "lists";
      severity?: "info" | "warning";
      feed?: string | null;
      feed_provider?: string | null;
      details: Record<string, unknown>;
    }) => ({
      type: "operational" as const,
      severity: "warning" as const,
      edge: null,
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-11-24T01:00:00Z",
      last_seen: "2026-11-24T02:00:00Z",
      count: 1,
      state: "open" as const,
      resolved_by_hand: false,
      ...overrides,
    });

    const allAlerts = [
      makeAlert({
        id: 304,
        kind: "feed_down",
        dedupe_key: "feed_down:misp-feed",
        title: "Feed MISP threat list: every check has failed for an hour",
        area: "health",
        feed: "misp-feed",
        feed_provider: "misp",
        details: { since: "2026-11-24T01:00:00Z", last_error: "HTTP 502", file_gone: false, provider: "misp" },
      }),
      makeAlert({
        id: 305,
        kind: "feed_added",
        dedupe_key: "feed_added:oisd-new",
        title: "New feed OISD: review it for bundles",
        area: "lists",
        severity: "info",
        feed: "oisd-new",
        feed_provider: "oisd",
        details: { provider: "oisd", file: "big.txt" },
      }),
      makeAlert({
        id: 306,
        kind: "feed_limit_reached",
        dedupe_key: "feed_limit_reached:oisd",
        title: "Feed provider oisd: 2 selected files got no feed, the configuration's feed limit (100) is reached",
        area: "lists",
        feed_provider: "oisd",
        details: { provider: "oisd", limit: 100, feeds: 100, skipped: 2, files: ["a.txt", "b.txt"] },
      }),
      makeAlert({
        id: 307,
        kind: "lookup_provider_auth_failed",
        dedupe_key: "lookup_provider_auth_failed:q9",
        title: "Lookup provider q9 credentials failed",
        area: "health",
        details: { provider: "q9", failed_on_core: true, failed_on_edges: [], retry_at: null },
      }),
      makeAlert({
        id: 308,
        kind: "lookup_self_test_failed",
        dedupe_key: "lookup_self_test_failed:q9",
        title: "Lookup provider q9 failed its self-test twice",
        area: "health",
        details: {
          provider: "q9",
          provider_name: "Quad9",
          name: "test.example",
          expect: "block",
          result: "wrong",
          verdict: "allow",
        },
      }),
    ];
    mockApi([
      { method: "GET", path: "/alerts", body: { items: allAlerts, next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feed-providers",
        body: {
          items: [
            { id: "misp", name: "misp" },
            { id: "oisd", name: "oisd" },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            { id: "misp-feed", name: "misp-feed" },
            { id: "oisd-new", name: "oisd-new" },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/lookup-providers",
        body: {
          items: [
            {
              id: "q9",
              name: "q9",
              kind: "dns_rbl",
              enabled: true,
              config: {},
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/lookup-providers/q9/status",
        body: {
          id: "q9",
          state: "active",
          instances: [],
          last_self_test: null,
          cache_generation: "gen-1",
          flush_state: "confirmed",
          flush_history: [],
        },
      },
      ...allAlerts.map((alert) => ({
        method: "GET" as const,
        path: `/alerts/${alert.id}`,
        body: { alert, history: [], history_dropped: 0 },
      })),
    ]);

    async function renderInspector(alertId: number, heading: string) {
      const rendered = renderLive(`/alerts/${alertId}`);
      await screen.findByText(heading);
      const inspector = rendered.container.querySelector<HTMLElement>(".inspector");
      expect(inspector).not.toBeNull();
      return { rendered, inspector: inspector! };
    }

    for (const [id, provider, feed] of [
      [304, "misp", "misp-feed"],
      [305, "oisd", "oisd-new"],
      [306, "oisd", null],
    ] as const) {
      const view = await renderInspector(id, "Related");
      expect(within(view.inspector).getByRole("link", { name: new RegExp(`${provider}.*Feed provider`, "i") })).toHaveAttribute(
        "href",
        `/feed-providers/${provider}`,
      );
      if (feed) {
        expect(within(view.inspector).getByRole("link", { name: new RegExp(`${feed}.*Feed$`, "i") })).toHaveAttribute(
          "href",
          `/feeds/${feed}`,
        );
      }
      expect(within(view.inspector).queryByRole("link", { name: /Lookup provider/i })).not.toBeInTheDocument();
      expect(view.inspector.querySelector('a[href^="/lookup-providers/"]')).toBeNull();
      view.rendered.unmount();
    }

    for (const id of [307, 308]) {
      const view = await renderInspector(id, "Related");
      expect(within(view.inspector).getByRole("link", { name: /q9.*Lookup provider/i })).toHaveAttribute(
        "href",
        "/lookup-providers/q9",
      );
      expect(within(view.inspector).queryByRole("link", { name: /Feed provider/i })).not.toBeInTheDocument();
      view.rendered.unmount();
    }
  });

  it("includes resolved alerts, alert IDs, bundles and lookups in live global search with contiguous groups", async () => {
    const alerts = Array.from({ length: 6 }, (_, i) => ({
      id: 100 + i,
      kind: "feed_held",
      dedupe_key: `feed_held:f-${i}`,
      title: `Match item alert ${i}`,
      type: "operational",
      area: "lists",
      severity: "warning",
      edge: null,
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-11-24T01:00:00Z",
      last_seen: "2026-11-24T01:05:00Z",
      count: 1,
      state: i === 0 ? "resolved" : "open",
      resolved_by_hand: i === 0,
      details: {},
    }));
    mockApi([
      {
        method: "GET",
        path: "/alerts",
        body: (req: Call) => {
          if (req.query.get("state") === "open") {
            return { items: alerts.slice(1), next_cursor: null };
          }
          if (req.query.get("cursor") === "page2") {
            return { items: [alerts[0]], next_cursor: null };
          }
          return { items: alerts.slice(1), next_cursor: "page2" };
        },
      },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/bundles",
        body: { items: [{ id: "match-bundle", name: "Match item bundle", purpose: "block", feeds: [] }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/lookup-providers",
        body: { items: [{ id: "match-lookup", name: "Match item lookup", module: "dns", category: "security" }], next_cursor: null },
      },
    ]);

    renderLive("/overview");
    await screen.findByRole("heading", { name: "Overview" });
    // Overview link rows must not nest interactive time buttons inside anchors.
    expect(document.querySelectorAll("a .time-trigger")).toHaveLength(0);

    fireEvent.click(screen.getByRole("button", { name: "Search Picket" }));
    const searchBox = await screen.findByLabelText("Search everywhere");
    fireEvent.change(searchBox, { target: { value: "Match item" } });

    expect(await screen.findByText("Match item bundle")).toBeInTheDocument();
    expect(screen.getByText("Match item lookup")).toBeInTheDocument();
    const showAll = await screen.findByRole("link", { name: /Show matches in Alerts/ });
    expect(showAll).toHaveAttribute("href", "/alerts?q=Match+item&state=all");
    // Open alerts take priority in the top-5 preview; narrowing to the page-2 resolved alert still finds it.
    fireEvent.change(searchBox, { target: { value: "Match item alert 0" } });
    expect(await screen.findByText("Resolved alert")).toBeInTheDocument();
    fireEvent.change(searchBox, { target: { value: "Match item" } });
    fireEvent.click(await screen.findByRole("link", { name: /Show matches in Alerts/ }));
    expect(await screen.findByRole("heading", { name: "Alerts" })).toBeInTheDocument();
    expect(window.location.pathname + window.location.search).toBe("/alerts?q=Match+item&state=all");
  });

  it("uses a single roving tab stop for live diagnostics timestamps and syncs filters to the URL", async () => {
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/diagnostics/core",
        body: {
          items: [
            { id: 1, at: "2026-11-24T01:00:00Z", severity: "info", target: "core", text: "first line" },
            { id: 2, at: "2026-11-24T01:01:00Z", severity: "warn", target: "core", text: "second line" },
          ],
          next_cursor: null,
          gap: null,
        },
      },
    ]);

    renderLive("/diagnostics?q=line&severity=info");
    expect(await screen.findByText("first line")).toBeInTheDocument();
    expect(screen.getByLabelText("Search logs")).toHaveValue("line");

    const triggers = Array.from(document.querySelectorAll<HTMLButtonElement>(".log-lines tbody .time-trigger"));
    expect(triggers).toHaveLength(2);
    expect(triggers.filter((el) => el.tabIndex === 0)).toHaveLength(1);
    expect(triggers[0]?.tabIndex).toBe(0);
    expect(triggers[1]?.tabIndex).toBe(-1);

    triggers[0]!.focus();
    fireEvent.keyDown(triggers[0]!, { key: "ArrowDown" });
    expect(triggers[0]?.tabIndex).toBe(-1);
    expect(triggers[1]?.tabIndex).toBe(0);
  });

  it("uses consistent bundle headings and preserves UniFi casing on live resource search", async () => {
    mockApi([
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [{ id: "e-home", name: "Home gateway", status: { edge: "e-home", online: true, last_seen: "2026-11-24T01:00:00Z", conditions: [] } }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/bundles",
        body: { items: [{ id: "b-block", name: "Common blocks", purpose: "block", feeds: [] }], next_cursor: null },
      },
      { method: "GET", path: "/bundles/status", body: { items: [{ bundle: "b-block", status: "ready", head: "abcdef1234567890", built_at: "2026-11-24T01:00:00Z" }] } },
    ]);

    renderLive("/unifi-devices");
    expect(await screen.findByRole("heading", { name: "UniFi Devices", level: 1 })).toBeInTheDocument();
    expect(document.querySelectorAll("tbody .time-trigger")).toHaveLength(0);

    fireEvent.click(screen.getByRole("link", { name: "Bundles" }));
    expect(await screen.findByText("Common blocks")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("link", { name: /Common blocks/ }));
    const heading = await within(screen.getByRole("tabpanel", { name: "Overview" })).findByRole("heading", { name: "Common blocks" });
    expect(heading.closest(".identity")).toHaveTextContent("Block bundle");
  });
});
