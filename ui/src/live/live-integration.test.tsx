// Live Core integration checks covering shell state, non-session refusals, dataset headers,
// password-change policy in Administration, in-flight Load more guards, and error isolation.
import { QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { alertFrame } from "@/test/events";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { openSocket, reconnect, socket, sockets } from "@/test/sockets";
import { LiveApp } from "./app";
import { LiveTimePicker } from "./time-range";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeAlert(id: number, title: string, state: "open" | "resolved" = "open") {
  return {
    id,
    kind: "edge_offline",
    dedupe_key: `edge_offline:e-${id}`,
    severity: "critical",
    area: "health",
    state,
    resolved_by_hand: false,
    title,
    summary: `Gateway e-${id} is offline`,
    detail: { edge: `e-${id}` },
    edge: `e-${id}`,
    resource_kind: "edge",
    resource_id: `e-${id}`,
    first_seen: "2026-11-24T01:00:00Z",
    last_seen: "2026-11-24T02:00:00Z",
    resolved_at: null,
    count: 1,
  };
}

function makeSettings(version = "v1") {
  return {
    version,
    stored: [] as string[],
    release_keys: ["RWSamplePublicKey0001"],
    settings: {
      web: { port: 8443, session_idle: "1h", session_lifetime: "12h", names: ["picket.home.arpa"] },
      downloads: { port: 8444 },
      edge_api: { port: 8445 },
      edge_dns: { name: "dns.home.arpa" },
    },
    lanca: { zones: ["home.arpa"], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
  };
}

describe("live shell, connection state, title, open-alert count, and finder", () => {
  it("tracks document title, WS connection badge, live open-alert count, plain-HTTP warning, and Ctrl+K finder", async () => {
    let openAlerts = [makeAlert(1, "Primary gateway unreachable")];

    mockApi([
      {
        method: "GET",
        path: "/identity",
        body: {
          instance_id: "inst-shell-1",
          fingerprint: "SHA256:shell",
          dataset: "d-shell-1",
          version: "0.2.0",
          plain_http: true,
          lanca_zones: ["home.arpa"],
          services: { downloads: "", root: "", downloads_http: null, metrics: null },
        },
      },
      {
        method: "GET",
        path: "/alerts",
        pure: true,
        body: () => ({ items: openAlerts, next_cursor: null }),
      },
      {
        method: "GET",
        path: "/alerts/1",
        body: () => ({
          alert: openAlerts[0],
          history: [
            {
              at: "2026-11-24T01:00:00Z",
              event: "opened",
              by_hand: false,
              summary: "Gateway e-1 is offline",
              detail: { edge: "e-1" },
            },
          ],
        }),
      },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "gw-live-1",
              name: "Workshop Gateway",
              online: true,
              version: "0.2.0",
              config_version: 3,
              last_seen: "2026-11-24T02:00:00Z",
              conditions: [],
              bundles: [],
            },
          ],
        },
      },
    ]);

    renderLive("/overview");
    expect(await screen.findByRole("heading", { name: "Overview", level: 1 })).toBeInTheDocument();
    expect(document.title).toBe("Overview · Picket");

    // Plain HTTP warning renders from identity.plain_http and dismisses cleanly.
    expect(screen.getByText("Unencrypted connection")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText("Unencrypted connection")).not.toBeInTheDocument();

    // Connection indicator begins as Connecting…, hides once open, and shows Reconnecting… after drop.
    expect(screen.getByText("Connecting…")).toBeInTheDocument();
    openSocket();
    await waitFor(() => expect(screen.queryByText("Connecting…")).not.toBeInTheDocument());

    const countBeforeClose = sockets().length;
    const ws1 = socket();
    act(() => ws1.onclose?.({ code: 1006 }));
    expect(await screen.findByText("Reconnecting…")).toBeInTheDocument();

    // Open-alerts sidebar badge reflects live open alerts and updates when a WS alert frame lands.
    await waitFor(() => {
      expect(screen.getByRole("link", { name: "Alerts, 1 open" })).toBeInTheDocument();
    });
    openAlerts = [makeAlert(1, "Primary gateway unreachable"), makeAlert(2, "Feed download stalled")];
    await waitFor(() => expect(sockets().length).toBeGreaterThan(countBeforeClose), { timeout: 8000 });
    openSocket();
    await waitFor(() => expect(screen.queryByText("Reconnecting…")).not.toBeInTheDocument());
    act(() => socket().emit(alertFrame([openAlerts[1]!])));
    await waitFor(() => {
      expect(screen.getByRole("link", { name: "Alerts, 2 open" })).toBeInTheDocument();
    });

    // Ctrl+K opens LiveFinder with live alerts and gateways, navigates on click, and Escape closes the inspector.
    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    const searchInput = await screen.findByRole("textbox", { name: "Search everywhere" });
    fireEvent.change(searchInput, { target: { value: "Primary gateway" } });
    fireEvent.click(await screen.findByRole("link", { name: /Primary gateway unreachable/i }));

    expect(await screen.findByRole("heading", { name: "Alerts", level: 1 })).toBeInTheDocument();
    expect(document.title).toBe("Alerts · Picket");
    expect(await screen.findByRole("complementary", { name: "Details" })).toBeInTheDocument();

    fireEvent.keyDown(document.body, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByRole("complementary", { name: "Details" })).not.toBeInTheDocument();
    });

    // Unknown route updates document title to Page not found.
    act(() => {
      window.history.pushState(null, "", "/unknown-live-route");
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    expect(await screen.findByRole("heading", { name: "Page not found", level: 1 })).toBeInTheDocument();
    expect(document.title).toBe("Page not found · Picket");
  });

  it("keeps the shell signed in when Core answers 403 or a non-session 401 on a data endpoint", async () => {
    let alertsStatus = 403;
    let alertsCode = "forbidden";

    mockApi([
      {
        method: "GET",
        path: "/alerts",
        body: () =>
          reply(alertsStatus, {
            error: { code: alertsCode, message: "access restricted for this resource" },
          }),
      },
    ]);

    renderLive("/alerts");
    expect(await screen.findByRole("heading", { name: "Alerts", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText(/access restricted for this resource/i)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Sign in to Picket" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Session expired" })).not.toBeInTheDocument();

    // A 401 whose error code is not session_expired / unauthenticated also does not lock the shell.
    alertsStatus = 401;
    alertsCode = "upstream_auth_failed";
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => {
      expect(screen.getByText(/access restricted for this resource/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("heading", { name: "Sign in to Picket" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Session expired" })).not.toBeInTheDocument();
  });
});

describe("live identity bootstrap, dataset headers, and same-version reconnect", () => {
  it("gates the workspace while GET /identity fails, sends X-Picket-Dataset on writes, and shows no banner on same-version reconnect", async () => {
    let identityFails = true;
    const putDatasetHeaders: (string | null)[] = [];

    mockApi([
      {
        method: "GET",
        path: "/identity",
        body: () => {
          if (identityFails) {
            return reply(503, { error: { code: "unavailable", message: "core starting up" } });
          }
          return {
            instance_id: "inst-ds-1",
            fingerprint: "SHA256:dataset",
            dataset: "d-dataset-42",
            version: "0.2.0",
            plain_http: false,
            lanca_zones: ["home.arpa"],
            services: { downloads: "", root: "", downloads_http: null, metrics: null },
          };
        },
      },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => makeSettings("v1"),
      },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: (c: Call) => {
          putDatasetHeaders.push(c.headers.get("X-Picket-Dataset"));
          return makeSettings("v2");
        },
      },
    ]);

    renderLive("/administration");
    expect(await screen.findByRole("heading", { name: "Unable to load Core identity" })).toBeInTheDocument();
    expect(screen.getByText(/core starting up/i)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Administration", level: 1 })).not.toBeInTheDocument();

    // Retry recovers bootstrap and unlocks the live Administration screen.
    identityFails = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("heading", { name: "Administration", level: 1 })).toBeInTheDocument();

    // Live write carries the X-Picket-Dataset recorded at bootstrap.
    const idleInput = await screen.findByRole("textbox", { name: "Idle timeout" });
    fireEvent.change(idleInput, { target: { value: "90m" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(putDatasetHeaders).toEqual(["d-dataset-42"]);

    // Reconnecting WS with the same Core version and same dataset shows neither update nor replacement banner.
    openSocket();
    await reconnect();
    act(() => socket().emit({ type: "hello", dataset: "d-dataset-42", version: "0.2.0" }));
    await waitFor(() => expect(screen.queryByText("Reconnecting…")).not.toBeInTheDocument());
    expect(screen.queryByText(/Picket Core updated/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Core data replaced/i)).not.toBeInTheDocument();
  });
});

describe("live Administration password policy, validation, refusals, and initial-password reminder", () => {
  it("validates locally, checks autocomplete and paste guard, preserves fields on 403/429, and clears initial-password reminders on success", async () => {
    let initialPassword = true;
    let passwordCalls = 0;
    let nextStatus: 200 | 403 | 429 = 403;

    const api = mockApi([
      {
        method: "GET",
        path: "/account",
        body: () => ({
          user: "admin",
          provider: "local",
          initial_password: initialPassword,
          password_changed_at: initialPassword ? null : "2026-11-24T03:00:00Z",
          theme: null,
          compact_rows: false,
        }),
      },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => makeSettings("v1"),
      },
      {
        method: "POST",
        path: "/account/password",
        refuses: true,
        headers: { "Retry-After": "45" },
        body: () => {
          passwordCalls += 1;
          if (nextStatus === 403) {
            return reply(403, { error: { code: "forbidden", message: "the current password is wrong" } });
          }
          if (nextStatus === 429) {
            return reply(429, { error: { code: "too_many_requests", message: "too many password attempts" } });
          }
          initialPassword = false;
          return reply(204, undefined);
        },
      },
    ]);

    renderLive("/overview");
    expect(await screen.findByRole("heading", { name: "Set administrator password" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Continue for now" }));

    // The initial-password reminder opens the panel over the page.
    expect(await screen.findByRole("heading", { name: "Overview", level: 1 })).toBeInTheDocument();
    expect(screen.getByText("Still using the initial password")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    const panel = await screen.findByRole("dialog", { name: "Change password" });

    const currentInput = screen.getByLabelText<HTMLInputElement>("Current password");
    const newInput = screen.getByLabelText<HTMLInputElement>("New password");
    const confirmInput = screen.getByLabelText<HTMLInputElement>("Confirm new password");
    const usernameInput = document.querySelector<HTMLInputElement>('input[autocomplete="username"]');

    expect(usernameInput?.value).toBe("admin");
    expect(currentInput.getAttribute("autocomplete")).toBe("current-password");
    expect(newInput.getAttribute("autocomplete")).toBe("new-password");
    expect(confirmInput.getAttribute("autocomplete")).toBe("new-password");

    // Client-side validation rejects mismatch, over-1024-byte UTF-8, and pasted control characters without calling Core.
    fireEvent.change(currentInput, { target: { value: "old-pass" } });
    fireEvent.change(newInput, { target: { value: "short" } });
    fireEvent.change(confirmInput, { target: { value: "different" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Change password" }));
    expect(await screen.findByText("The new passwords don't match.")).toBeInTheDocument();
    expect(passwordCalls).toBe(0);

    const overLimit = "é".repeat(513); // 1,026 UTF-8 bytes
    fireEvent.change(newInput, { target: { value: overLimit } });
    fireEvent.change(confirmInput, { target: { value: overLimit } });
    fireEvent.click(within(panel).getByRole("button", { name: "Change password" }));
    expect(await screen.findByText(/1,024 bytes/i)).toBeInTheDocument();
    expect(passwordCalls).toBe(0);

    fireEvent.paste(newInput, { clipboardData: { getData: () => "bad\npassword" } });
    expect(await screen.findByText("Password not pasted")).toBeInTheDocument();
    expect(within(panel).getByRole("button", { name: "Change password" })).toBeDisabled();
    fireEvent.change(newInput, { target: { value: "ok-1" } });
    fireEvent.change(confirmInput, { target: { value: "ok-1" } });
    expect(screen.queryByText("Password not pasted")).not.toBeInTheDocument();

    // Wrong current password (403) displays Core's refusal and keeps the typed inputs intact.
    fireEvent.click(within(panel).getByRole("button", { name: "Change password" }));
    expect(await screen.findByText(/the current password is wrong/i)).toBeInTheDocument();
    expect(passwordCalls).toBe(1);
    expect(currentInput.value).toBe("old-pass");
    expect(newInput.value).toBe("ok-1");
    expect(confirmInput.value).toBe("ok-1");

    // Rate limit (429 + Retry-After) displays retry wait in words.
    nextStatus = 429;
    fireEvent.click(within(panel).getByRole("button", { name: "Change password" }));
    expect(await screen.findByText(/Try again in 45 s/i)).toBeInTheDocument();
    expect(passwordCalls).toBe(2);

    // A successful change closes the panel, refetches session + account, and clears initial-password notice.
    const accountReadsBefore = api.calls.filter((c) => c.method === "GET" && c.path === "/account").length;
    const sessionReadsBefore = api.calls.filter((c) => c.method === "GET" && c.path === "/session").length;
    nextStatus = 200;
    fireEvent.click(within(panel).getByRole("button", { name: "Change password" }));

    expect(await screen.findByText("Password changed")).toBeInTheDocument();
    await waitFor(() => {
      expect(panel).not.toBeInTheDocument();
      expect(screen.queryByText("Still using the initial password")).not.toBeInTheDocument();
    });
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/account").length).toBeGreaterThan(
      accountReadsBefore,
    );
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/session").length).toBeGreaterThan(
      sessionReadsBefore,
    );
  });
});

describe("live in-flight Load more guard and API error isolation", () => {
  it("disables Alerts Load more while a WebSocket alert refresh is in flight", async () => {
    let releaseRefresh: (() => void) | null = null;
    let listRequests = 0;

    mockApi([
      {
        method: "GET",
        path: "/alerts",
        body: () => {
          listRequests += 1;
          if (listRequests === 1) {
            return { items: [makeAlert(1, "Gateway offline")], next_cursor: "cursor-page-2" };
          }
          return new Promise((resolve) => {
            releaseRefresh = () =>
              resolve({
                items: [makeAlert(2, "Fresh WS alert"), makeAlert(1, "Gateway offline")],
                next_cursor: "cursor-page-2",
              });
          });
        },
      },
    ]);

    renderLive("/alerts");
    expect(await screen.findByText("Gateway offline")).toBeInTheDocument();
    openSocket();
    // Wait for first-open refresh if any, or reset to first settled load.
    await waitFor(() => expect(releaseRefresh).not.toBeNull());
    act(() => {
      const done = releaseRefresh;
      releaseRefresh = null;
      done?.();
    });
    expect(await screen.findByText("Fresh WS alert")).toBeInTheDocument();

    const loadMoreBtn = screen.getByRole("button", { name: "Load more" });
    expect(loadMoreBtn).toBeEnabled();

    // Trigger a live WebSocket alert event refresh and hold its response in flight.
    act(() => socket().emit(alertFrame([makeAlert(3, "New WS alert")])));
    await waitFor(() => expect(releaseRefresh).not.toBeNull());

    // Load more must be disabled while the event refresh is in flight so it cannot overtake it.
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Load more" })).toBeDisabled();
    });

    act(() => {
      const done = releaseRefresh;
      releaseRefresh = null;
      done?.();
    });
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Load more" })).toBeEnabled();
    });
  });

  it("never substitutes demo fixtures when live Core endpoints fail", async () => {
    const demoMarkers = [
      "Family tablet",
      "Reset demo data",
      "StevenBlack",
      "EXAMPLEPARTNERKEY01",
    ];
    const fail500 = () => reply(500, { error: { code: "internal", message: "core backend failed" } });

    mockApi([
      { method: "GET", path: "/alerts", body: fail500 },
      { method: "GET", path: "/edges", body: fail500 },
      { method: "GET", path: "/bundles", body: fail500 },
      { method: "GET", path: "/bundle-status", body: fail500 },
      { method: "GET", path: "/lookup-providers", body: fail500 },
      { method: "GET", path: "/diagnostics/core", body: fail500 },
      { method: "GET", path: "/settings", body: fail500 },
    ]);

    renderLive("/alerts");
    for (const [routePath, heading] of [
      ["/alerts", "Alerts"],
      ["/unifi-devices", "UniFi Devices"],
      ["/bundles", "Bundles"],
      ["/lookup-providers", "Lookup providers"],
      ["/diagnostics", "Diagnostics"],
      ["/administration", "Administration"],
    ] as const) {
      act(() => {
        window.history.pushState(null, "", routePath);
        window.dispatchEvent(new PopStateEvent("popstate"));
      });
      expect(await screen.findByRole("heading", { name: heading, level: 1 })).toBeInTheDocument();
      await waitFor(() => {
        expect(screen.getAllByRole("button", { name: "Retry" }).length).toBeGreaterThanOrEqual(1);
      });
      expect(screen.getAllByText(/core backend failed/i).length).toBeGreaterThanOrEqual(1);
      const bodyText = document.body.textContent;
      for (const marker of demoMarkers) {
        expect(bodyText, `${routePath} leaked demo marker ${marker}`).not.toContain(marker);
      }
    }
  });

  it("clears a pending discard dialog in LiveApp when browser Back is accepted and preserves it when cancelled", async () => {
    mockApi([
      { method: "GET", path: "/settings", body: makeSettings() },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alert-kinds", body: [] },
      { method: "GET", path: "/edges", body: [] },
    ]);
    renderLive("/administration");
    expect(await screen.findByRole("heading", { name: "Administration", level: 1 })).toBeInTheDocument();

    // Dirty the session limits so leaving triggers the discard guard.
    fireEvent.change(await screen.findByRole("textbox", { name: "Idle timeout" }), { target: { value: "45m" } });

    // Open the discard dialog by trying to navigate to Alerts.
    fireEvent.click(screen.getByRole("link", { name: /^Alerts/ }));
    expect(screen.getByText("Discard unsaved changes?")).toBeInTheDocument();

    // Cancelling browser Back keeps the editor and pending discard dialog open.
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(false);
    const goSpy = vi.spyOn(window.history, "go").mockImplementation(() => {});
    act(() => {
      window.history.replaceState({ picketIndex: 1 }, "", "/alerts");
      window.dispatchEvent(new PopStateEvent("popstate", { state: { picketIndex: 1 } }));
    });
    expect(confirmSpy).toHaveBeenCalledWith("Discard unsaved changes?");
    expect(goSpy).toHaveBeenCalledWith(-1);
    expect(screen.getByText("Discard unsaved changes?")).toBeInTheDocument();

    // Accepting browser Back traverses to /alerts and clears the stale discard dialog.
    confirmSpy.mockReturnValue(true);
    act(() => {
      window.history.replaceState({ picketIndex: 1 }, "", "/alerts");
      window.dispatchEvent(new PopStateEvent("popstate", { state: { picketIndex: 1 } }));
    });
    expect(screen.queryByText("Discard unsaved changes?")).not.toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Alerts", level: 1 })).toBeInTheDocument();
    confirmSpy.mockRestore();
    goSpy.mockRestore();
  });

  it("closes the phone navigation on Back, which shows the page before", async () => {
    mockApi([
      { method: "GET", path: "/settings", body: makeSettings() },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alert-kinds", body: [] },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);
    renderLive("/administration");
    await screen.findByRole("heading", { name: "Administration", level: 1 });
    fireEvent.click(screen.getByRole("link", { name: /^Alerts/ }));
    await screen.findByRole("heading", { name: "Alerts", level: 1 });
    fireEvent.click(screen.getByRole("button", { name: "More" }));
    expect(screen.getByRole("dialog", { name: "Navigation" })).toBeInTheDocument();

    act(() => window.history.back());
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Navigation" })).not.toBeInTheDocument());
    expect(await screen.findByRole("heading", { name: "Administration", level: 1 })).toBeInTheDocument();
  });

  it("preserves untouched To instants across New York autumn DST in LiveTimePicker and shows ambiguous offsets", () => {
    const previousTz = process.env.TZ;
    process.env.TZ = "America/New_York";
    vi.useFakeTimers();
    try {
      const now = Date.parse("2026-11-01T07:00:00.000Z");
      vi.setSystemTime(now);
      const originalFrom = Date.parse("2026-11-01T04:00:00.123Z");
      const originalTo = Date.parse("2026-11-01T06:30:00.456Z");
      const onChange = vi.fn();
      const qc = makeQueryClient();
      qc.setQueryData(["coverage"], {
        metrics: { retention_s: 72 * 3600, retained_from: null },
        query_logs: { retention_s: 72 * 3600, retained_from: null },
      });

      render(
        <QueryClientProvider client={qc}>
          <LiveTimePicker range={{ from: originalFrom, to: originalTo }} onChange={onChange} />
        </QueryClientProvider>,
      );

      fireEvent.click(screen.getByRole("button", { name: "Time range" }));
      fireEvent.click(screen.getByRole("button", { name: "Custom" }));

      const toOffsets = screen.getByRole("group", { name: "To offset" });
      expect(within(toOffsets).getByRole("button", { name: "UTC-05:00" })).toHaveAttribute("aria-pressed", "true");

      fireEvent.change(screen.getByLabelText("From"), { target: { value: "2026-11-01T01:30:00" } });
      const fromOffsets = screen.getByRole("group", { name: "From offset" });
      expect(within(fromOffsets).getByRole("button", { name: "UTC-04:00" })).toHaveAttribute("aria-pressed", "true");

      fireEvent.click(screen.getByRole("button", { name: "Apply" }));
      expect(onChange).toHaveBeenCalledWith({
        from: Date.parse("2026-11-01T05:30:00.000Z"),
        to: originalTo,
      });
    } finally {
      vi.useRealTimers();
      if (previousTz === undefined) delete process.env.TZ;
      else process.env.TZ = previousTz;
    }
  });

  it("refuses a time that New York's clocks skip in spring", () => {
    const previousTz = process.env.TZ;
    process.env.TZ = "America/New_York";
    vi.useFakeTimers();
    try {
      // On 8 March 2026 the clocks go from 02:00 to 03:00.
      const now = Date.parse("2026-03-08T09:00:00.000Z");
      vi.setSystemTime(now);
      const onChange = vi.fn();
      render(
        <QueryClientProvider client={makeQueryClient()}>
          <LiveTimePicker range={{ from: now - 6 * 3_600_000, to: now }} onChange={onChange} />
        </QueryClientProvider>,
      );
      fireEvent.click(screen.getByRole("button", { name: "Time range" }));
      fireEvent.click(screen.getByRole("button", { name: "Custom" }));
      expect(screen.getByRole("button", { name: "Apply" })).toBeEnabled();

      fireEvent.change(screen.getByLabelText("From"), { target: { value: "2026-03-08T02:30:00" } });
      expect(screen.getByText(/skipped by a clock change/i)).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled();

      fireEvent.change(screen.getByLabelText("From"), { target: { value: "2026-03-08T03:30:00" } });
      expect(screen.queryByText(/skipped by a clock change/i)).not.toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Apply" }));
      expect(onChange).toHaveBeenCalledWith({ from: Date.parse("2026-03-08T07:30:00.000Z"), to: now });
    } finally {
      vi.useRealTimers();
      if (previousTz === undefined) delete process.env.TZ;
      else process.env.TZ = previousTz;
    }
  });
});
