import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { ControllerView, PendingEdge, PolicyRow, UnifiEdgeStatus } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { expirableSession } from "@/test/helpers";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { saveEnded } from "@/test/save-bar";
import { hasDraft } from "@/shared/drafts";
import { revealSetting } from "@/shared/setting-focus";
import { LiveApp } from "./app";
import { resolveLiveSettingTarget } from "./finder-index";

const T0 = "2026-12-19T10:00:00Z";
const T1 = "2026-12-19T10:05:00Z";

// Synthetic SHA-256 display fingerprints and distinct 43-char base64url key_path values.
const FP_A = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const FP_A_NO_PAD = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const FP_B = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
const FP_PEND_1_DISPLAY = "SHA256:abc+def/0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ=";
const FP_PEND_1_PATH = "abc-def_0123456789ABCDEFGHIJKLMNOPQRSTUVWXY";
const FP_PEND_2_DISPLAY = "SHA256:zyx+wvu/9876543210ABCDEFGHIJKLMNOPQRSTUVWXYZ=";
const FP_PEND_2_PATH = "zyx-wvu_9876543210ABCDEFGHIJKLMNOPQRSTUVWXY";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function baseIdentity(overrides: Record<string, unknown> = {}) {
  return {
    version: "0.9.0",
    dataset: "ds-test",
    fingerprint: "SHA256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    plain_http: false,
    services: {
      edge_api: "https://198.51.100.1:7443",
      doh: "https://dns.example.test:8443/dns-query",
      downloads: "https://198.51.100.1:8080",
    },
    ...overrides,
  };
}

function baseSettings() {
  return {
    version: "s-1",
    stored: [],
    release_keys: [],
    settings: { edge_api: { port: 7443 } },
    lanca: { zones: [], fingerprint: "", clock_synced: true, listeners: [] },
  };
}

/** Gateway e1's list entry, pending list and status, read from `stored` so they follow its changes. */
function gatewayReadRoutes(stored: () => Record<string, unknown>): Route[] {
  return [
    {
      method: "GET",
      path: "/edges",
      pure: true,
      body: () => ({
        items: [
          {
            id: "e1",
            name: stored().name,
            key: stored().key,
            auto_update: true,
            firewall: { ack_wait_ms: 20 },
            status: { edge: "e1", online: true, last_seen: T0, conditions: [] },
          },
        ],
        next_cursor: null,
      }),
    },
    { method: "GET", path: "/edges/pending", pure: true, body: { items: [], next_cursor: null } },
    {
      method: "GET",
      path: "/edges/e1/status",
      pure: true,
      body: () => ({ edge: "e1", name: stored().name, online: true, last_seen: T0, conditions: [], requests: [], events: [] }),
    },
  ];
}

/** The UniFi reads a gateway's settings page makes beside its controller. */
const UNIFI_PAGE_ROUTES: Route[] = [
  { method: "GET", path: "/unifi/status", pure: true, body: { edges: [] } },
  { method: "GET", path: "/unifi/network-policies", pure: true, body: [] },
  { method: "GET", path: "/unifi/devices", pure: true, body: [] },
  { method: "GET", path: "/unifi/writes", pure: true, body: [] },
];

/** The secrets and trust stores the controller form offers. */
const CONTROLLER_FORM_ROUTES: Route[] = [
  { method: "GET", path: "/secrets", pure: true, body: { items: [{ name: "unifi-key" }] } },
  { method: "GET", path: "/trust-stores", pure: true, body: { items: [{ id: "ca-1", name: "Private CA" }], next_cursor: null } },
];

function makeController(overrides: Partial<ControllerView> = {}): ControllerView {
  return {
    edge: "e1",
    url: "https://198.51.100.2",
    api_key_secret: "unifi-key",
    api_key_set: true,
    generation: "gen-1",
    trust_store: "ca-1",
    pin_sha256: null,
    refresh_s: 300,
    max_age_s: 86400,
    updated_at: T0,
    ...overrides,
  };
}

function makeUnifiEdgeStatus(overrides: Partial<UnifiEdgeStatus> = {}): UnifiEdgeStatus {
  return {
    edge: "e1",
    name: "Home gateway",
    controller: makeController(),
    ready: true,
    site: { id: "s1", name: "Default", freshness: "fresh", observed_at: T0, clients_left_out: 0 },
    state: "active",
    lease_expires_at: "2026-12-20T10:00:00Z",
    ...overrides,
  };
}

function makePolicyRow(overrides: Partial<PolicyRow> = {}): PolicyRow {
  return {
    edge: "e1",
    network: "net-1",
    name: "Home LAN",
    generation: "gen-1",
    policy: { network: "net-1", destination: "enforce" },
    redirect: true,
    suspended: null,
    status: {
      network: "net-1",
      families: [
        { family: "ipv4", dns: "redirect" },
        { family: "ipv6", dns: "missing" },
      ],
    },
    nat: [
      { state: "verified", family: "ipv4", generation: "gen-1" },
      { state: "conflict", family: "ipv6", generation: "gen-1", error: { code: "conflict", detail: "admin rule" } },
    ],
    editable: true,
    off_only: false,
    ...overrides,
  };
}

describe("PR 1 · pending gateway keys, enrollment guidance, missing/unavailable reads, safe deletion, key confirmation, and conflict retries", () => {
  it("uses key_path for pending approve/dismiss, handles expiry and retryable failure, updates nav badge, and hides enrolment after first report (#1216, #1223)", async () => {
    let pendingItems: PendingEdge[] = [
      {
        key: FP_PEND_1_DISPLAY,
        key_path: FP_PEND_1_PATH,
        addr: "198.51.100.21:41234",
        claimed_name: "Lab gateway",
        first_seen: T0,
        last_seen: T1,
      },
      {
        key: FP_PEND_2_DISPLAY,
        key_path: FP_PEND_2_PATH,
        addr: "198.51.100.22:41235",
        claimed_name: "Garage gateway",
        first_seen: T0,
        last_seen: T1,
      },
    ];
    let approve!: () => void;
    const approving = new Promise<void>((resolve) => {
      approve = resolve;
    });
    let failFirstApprove = true;
    let dismissExpired = false;
    let edgeReportedState: "never" | "online" | "offline" = "never";
    let edges: Record<string, unknown>[] = [];
    let identityData = baseIdentity();

    const api = mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => identityData },
      { method: "GET", path: "/settings", pure: true, body: () => baseSettings() },
      { method: "GET", path: "/edges", pure: true, body: () => ({ items: edges, next_cursor: null }) },
      { method: "GET", path: "/edges/pending", pure: true, body: () => ({ items: pendingItems, next_cursor: null }) },
      { method: "GET", path: "/unifi/devices", pure: true, body: [] },
      { method: "GET", path: "/unifi/controllers", pure: true, body: [] },
      { method: "GET", path: "/unifi/status", pure: true, body: { edges: [] } },
      { method: "GET", path: "/unifi/network-policies", pure: true, body: [] },
      { method: "GET", path: "/unifi/writes", pure: true, body: [] },
      { method: "GET", path: "/alerts", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/allow-grants", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      {
        method: "POST",
        path: new RegExp(`^/edges/pending/${FP_PEND_1_PATH}/approve$`),
        refuses: true,
        body: async (c: Call) => {
          if (failFirstApprove) {
            failFirstApprove = false;
            return reply(500, { error: { code: "internal", message: "Temporary write failure" } });
          }
          await approving;
          const body = c.body as { name: string };
          pendingItems = pendingItems.filter((p) => p.key_path !== FP_PEND_1_PATH);
          edges = [
            {
              id: "e-lab",
              name: body.name,
              key: FP_PEND_1_DISPLAY,
              status: { edge: "e-lab", online: false, last_seen: null, conditions: [] },
            },
          ];
          return reply(201, { id: "e-lab", warnings: [] });
        },
      },
      {
        method: "DELETE",
        path: new RegExp(`^/edges/pending/${FP_PEND_2_PATH}$`),
        refuses: true,
        body: () => {
          pendingItems = pendingItems.filter((p) => p.key_path !== FP_PEND_2_PATH);
          if (dismissExpired) {
            return reply(404, { error: { code: "not_found", message: "no pending edge with that key" } });
          }
          return reply(204, null);
        },
      },
      {
        method: "GET",
        path: "/edges/e-lab/status",
        pure: true,
        body: () => ({
          edge: "e-lab",
          name: "Lab Primary",
          online: edgeReportedState === "online",
          last_seen: edgeReportedState === "never" ? null : T1,
          hello: edgeReportedState === "never" ? null : { edge_version: "0.9.0", arch: "aarch64" },
          conditions: [],
          release_state: { running: edgeReportedState === "never" ? null : "0.9.0", offered: "0.9.0", next: "none" },
          requests: [],
          events: [],
        }),
      },
      {
        method: "GET",
        path: "/edges/e-lab/resolved",
        pure: true,
        body: {
          stored: { id: "e-lab", name: "Lab Primary", key: FP_PEND_1_DISPLAY },
          effective: { id: "e-lab", name: "Lab Primary", key: FP_PEND_1_DISPLAY, auto_update: true, firewall: { ack_wait_ms: 20 } },
          inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
          revision: "rev-1",
        },
      },
    ]);

    const { qc } = renderLive("/unifi-devices/new");

    // Sidebar nav badge shows pending count without creating an alert.
    const unifiNav = await screen.findByRole("link", { name: "UniFi Devices, 2 pending keys" });
    expect(unifiNav).toHaveTextContent("2");
    expect(screen.getByRole("link", { name: "Alerts, 0 open" })).toBeInTheDocument();

    const inspector = await screen.findByRole("complementary", { name: "Details" });
    // Core enrolment address stays distinct from DoH.
    expect(within(inspector).getByText("https://198.51.100.1:7443")).toBeInTheDocument();
    expect(within(inspector).queryByText("https://dns.example.test:8443/dns-query")).not.toBeInTheDocument();
    // Before a key is approved, what that does to a gateway that answers DNS now.
    expect(within(inspector).getByText(/takes its settings from this Core.*refuses all DNS queries/)).toBeInTheDocument();
    // Display fingerprint remains visible for comparison.
    expect(within(inspector).getByText(FP_PEND_1_DISPLAY)).toBeInTheDocument();
    expect(within(inspector).getByText(FP_PEND_2_DISPLAY)).toBeInTheDocument();

    // Dismissing an expired pending key sends DELETE with key_path and surfaces the expiry banner after refresh.
    dismissExpired = true;
    const secondCard = within(inspector).getByText(FP_PEND_2_DISPLAY).closest(".live-card") as HTMLElement;
    fireEvent.click(within(secondCard).getByRole("button", { name: "Dismiss" }));
    expect(await within(inspector).findByText("Pending key no longer available")).toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "DELETE" && c.path === `/edges/pending/${FP_PEND_2_PATH}`)).toBe(true);
    await waitFor(() => expect(screen.getByRole("link", { name: "UniFi Devices, 1 pending key" })).toBeInTheDocument());

    // Retryable failure on approve keeps custom name and allows retry, using key_path (never display fingerprint).
    const firstCard = within(inspector).getByText(FP_PEND_1_DISPLAY).closest(".live-card") as HTMLElement;
    const nameInput = within(firstCard).getByLabelText(`Name for ${FP_PEND_1_DISPLAY}`);
    fireEvent.change(nameInput, { target: { value: "Lab Primary" } });
    fireEvent.click(within(firstCard).getByRole("button", { name: "Approve gateway" }));
    expect(await within(firstCard).findByText(/Temporary write failure/i)).toBeInTheDocument();
    expect(nameInput).toHaveValue("Lab Primary");

    fireEvent.click(within(firstCard).getByRole("button", { name: "Approve gateway" }));
    await waitFor(() => expect(nameInput).toBeDisabled());
    approve();
    expect(await screen.findByText("Gateway approved")).toBeInTheDocument();
    const approveCalls = api.calls.filter(
      (c) => c.method === "POST" && c.path === `/edges/pending/${FP_PEND_1_PATH}/approve`,
    );
    expect(approveCalls).toHaveLength(2);
    expect(approveCalls[1]?.body).toEqual({ name: "Lab Primary" });
    await waitFor(() => expect(window.location.pathname).toBe("/unifi-devices/e-lab"));
    await waitFor(() => expect(screen.getByRole("link", { name: "UniFi Devices" })).toBeInTheDocument());

    // Never-connected gateway shows Connect to Core with first-report guidance.
    const labInspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(labInspector).findByText("Never connected")).toBeInTheDocument();
    expect(within(labInspector).getByText(/has not reported to Core yet/i)).toBeInTheDocument();
    expect(within(labInspector).getByText("https://198.51.100.1:7443")).toBeInTheDocument();

    // Missing edge_api address preserves literal-IP fallback guidance.
    identityData = baseIdentity({ services: { doh: "https://dns.example.test:8443/dns-query" } });
    await qc.invalidateQueries({ queryKey: ["identity"] });
    expect(await screen.findByText(/Edges require Core's literal IP address on port/i)).toBeInTheDocument();

    // Once the gateway reports (online), enrolment setup hides.
    edgeReportedState = "online";
    await qc.invalidateQueries({ queryKey: ["edges", "e-lab", "status"] });
    expect(await within(screen.getByRole("complementary", { name: "Details" })).findByText("Online")).toBeInTheDocument();
    expect(screen.queryByText("Connect to Core")).not.toBeInTheDocument();

    // When a previously connected gateway goes offline, enrolment setup remains hidden.
    edgeReportedState = "offline";
    await qc.invalidateQueries({ queryKey: ["edges", "e-lab", "status"] });
    expect(await within(screen.getByRole("complementary", { name: "Details" })).findByText("Offline")).toBeInTheDocument();
    expect(screen.queryByText("Connect to Core")).not.toBeInTheDocument();
  });

  it("doesn't rename a gateway that got another name elsewhere", async () => {
    let stored: Record<string, unknown> = { id: "e1", name: "Home gateway", key: FP_A };
    const puts: unknown[] = [];
    mockApi([
      ...gatewayReadRoutes(() => stored),
      ...UNIFI_PAGE_ROUTES,
      { method: "GET", path: "/unifi/controllers", pure: true, body: [] },
      {
        method: "GET",
        path: "/edges/e1/resolved",
        pure: true,
        body: () => ({ stored, effective: stored, inherited: {}, revision: JSON.stringify(stored) }),
      },
      { method: "PUT", path: "/edges/e1", body: (c: Call) => puts.push((stored = c.body as Record<string, unknown>)) && { ok: true } },
    ]);
    renderLive("/unifi-devices/e1");
    fireEvent.click(await screen.findByRole("button", { name: "Rename Home gateway" }));
    const input = screen.getByRole("textbox", { name: "Rename" });
    stored = { ...stored, name: "Elsewhere" };
    fireEvent.change(input, { target: { value: "Mine" } });
    fireEvent.keyDown(input, { key: "Enter" });
    expect(await screen.findByText("It was renamed to “Elsewhere” in the meantime.")).toBeInTheDocument();
    expect(puts).toEqual([]);

    fireEvent.keyDown(input, { key: "Escape" });
    fireEvent.click(await screen.findByRole("button", { name: "Rename Elsewhere" }));
    fireEvent.change(screen.getByRole("textbox", { name: "Rename" }), { target: { value: "Mine" } });
    fireEvent.keyDown(screen.getByRole("textbox", { name: "Rename" }), { key: "Enter" });
    expect(await screen.findByText("Renamed to Mine")).toBeInTheDocument();
    expect(puts).toHaveLength(1);
  });

  it("doesn't save a rename or an edit in Settings while Core can't read the gateway's own settings", async () => {
    const gateway = { id: "e1", name: "Home gateway", key: FP_A };
    let stored: unknown = gateway;
    const puts: unknown[] = [];
    mockApi([
      ...gatewayReadRoutes(() => gateway),
      ...UNIFI_PAGE_ROUTES,
      { method: "GET", path: "/unifi/controllers", pure: true, body: [] },
      {
        method: "GET",
        path: "/edges/e1/resolved",
        pure: true,
        body: () => ({ stored, effective: gateway, inherited: {}, revision: "r1" }),
      },
      { method: "PUT", path: "/edges/e1", body: (c: Call) => puts.push(c.body) && { ok: true } },
    ]);
    const unread = "Core could not read what this gateway sets here, so it was not changed.";
    const view = renderLive("/unifi-devices/e1");
    fireEvent.click(await screen.findByRole("button", { name: "Rename Home gateway" }));
    stored = null;
    fireEvent.change(screen.getByRole("textbox", { name: "Rename" }), { target: { value: "Mine" } });
    fireEvent.keyDown(screen.getByRole("textbox", { name: "Rename" }), { key: "Enter" });
    expect(await screen.findByText(unread)).toBeInTheDocument();
    view.unmount();

    stored = gateway;
    renderLive("/unifi-devices/e1/settings");
    const section = (await screen.findByLabelText("Gateway name")).closest("section") as HTMLElement;
    fireEvent.change(within(section).getByLabelText("Gateway name"), { target: { value: "Mine" } });
    stored = null;
    fireEvent.click(within(section).getByRole("button", { name: "Apply Changes" }));
    expect(await within(section).findByText(unread)).toBeInTheDocument();
    expect(puts).toEqual([]);
  });

  it("confirms gateway key replacement on normal save and conflict overwrite while keeping ordinary edits inline (#1219)", async () => {
    let stored: Record<string, unknown> = { id: "e1", name: "Home gateway", key: FP_A, cache: { size_mib: 16 } };
    let revision = "rev-1";
    let failConflictOnce = false;
    const putCalls: Array<{ body: Record<string, unknown>; baseRevision: string | null }> = [];

    mockApi([
      ...gatewayReadRoutes(() => stored),
      {
        method: "GET",
        path: "/edges/e1/resolved",
        pure: true,
        body: () => ({
          stored,
          effective: { ...stored, auto_update: true, firewall: { ack_wait_ms: 20 } },
          inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
          revision,
        }),
      },
      {
        method: "PUT",
        path: "/edges/e1",
        refuses: true,
        body: (c: Call) => {
          if (failConflictOnce) {
            failConflictOnce = false;
            revision = "rev-2";
            stored = { ...stored, name: "Edited elsewhere" };
            return reply(409, { error: { code: "intent_changed", message: "Gateway changed elsewhere." } });
          }
          const body = c.body as Record<string, unknown>;
          putCalls.push({ body, baseRevision: c.query.get("base_revision") });
          stored = body;
          revision = `rev-${putCalls.length + 2}`;
          return { ok: true };
        },
      },
      { method: "GET", path: "/unifi/controllers", pure: true, body: [] },
      { method: "GET", path: "/unifi/status", pure: true, body: { edges: [] } },
      { method: "GET", path: "/unifi/network-policies", pure: true, body: [] },
      { method: "GET", path: "/unifi/devices", pure: true, body: [] },
      { method: "GET", path: "/unifi/writes", pure: true, body: [] },
    ]);

    renderLive("/unifi-devices/e1/settings");
    const nameInput = await screen.findByLabelText("Gateway name");
    const keyInput = screen.getByLabelText("Key fingerprint");
    const help = screen.getByRole("button", { name: "Help for Key fingerprint" });
    fireEvent.click(help);
    expect(await screen.findByText(/picket-edge key.*rejects the old key/)).toBeInTheDocument();
    fireEvent.click(help);

    // The same key without padding is no edit: it saves inline without confirmation dialog and stays as stored.
    fireEvent.change(nameInput, { target: { value: "Primary gateway" } });
    fireEvent.change(keyInput, { target: { value: FP_A_NO_PAD } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
    expect(screen.queryByText("Replace gateway key fingerprint?")).not.toBeInTheDocument();
    expect(putCalls).toHaveLength(1);

    // Invalid key shows inline error and does not open confirmation dialog.
    fireEvent.change(keyInput, { target: { value: "not-a-fingerprint" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Enter a valid SHA256 fingerprint.")).toBeInTheDocument();
    expect(screen.queryByText("Replace gateway key fingerprint?")).not.toBeInTheDocument();
    expect(putCalls).toHaveLength(1);

    // Valid new key opens confirmation dialog with gateway, old/new fingerprints, and impact.
    fireEvent.change(keyInput, { target: { value: FP_B } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Replace gateway key fingerprint?")).toBeInTheDocument();
    expect(within(dialog).getByText(/stop accepting reports from the previous key/i)).toBeInTheDocument();
    expect(within(dialog).getByText(FP_A)).toBeInTheDocument();
    expect(within(dialog).getByText(FP_B)).toBeInTheDocument();
    expect(putCalls).toHaveLength(1);

    // Cancelling preserves draft and sends no write.
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(keyInput).toHaveValue(FP_B);
    expect(putCalls).toHaveLength(1);

    // Confirming when a 409 conflict occurs surfaces the conflict, and "Save mine over it" confirms key replacement again.
    failConflictOnce = true;
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Replace key" }));
    expect(await screen.findByText("Gateway changed elsewhere")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    const overwriteDialog = await screen.findByRole("dialog");
    expect(within(overwriteDialog).getByText("Replace gateway key fingerprint?")).toBeInTheDocument();
    fireEvent.click(within(overwriteDialog).getByRole("button", { name: "Replace key" }));
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
    expect(putCalls).toHaveLength(2);
    expect(putCalls[1]?.body.key).toBe(FP_B);
    expect(putCalls[1]?.body.cache).toEqual({ size_mib: 16 });
  });

  /** Gateway e1's settings as stored and as the form shows them, with every PUT that Core accepted. */
  function gatewaySettings(first: Record<string, unknown>) {
    const state = {
      stored: first,
      revision: "rev-1",
      puts: [] as Record<string, unknown>[],
      held: undefined as Promise<void> | undefined,
      refuse: false,
      /** Holds back the reads that follow core's answer to a save: of the gateway list, and of these settings. */
      listAfter: undefined as Promise<void> | undefined,
      settingsAfter: undefined as Promise<void> | undefined,
    };
    let answered = false;
    const [list, ...reads] = gatewayReadRoutes(() => state.stored);
    if (!list || list.path !== "/edges") throw new Error("the gateway list isn't the first route");
    const readList = list.body as (c: Call) => unknown;
    mockApi([
      {
        ...list,
        pure: false,
        body: async (c: Call) => {
          if (answered) await state.listAfter;
          return readList(c);
        },
      },
      ...reads,
      {
        method: "GET",
        path: "/edges/e1/resolved",
        body: async () => {
          if (answered) await state.settingsAfter;
          return {
            stored: state.stored,
            effective: { ...state.stored, auto_update: true, firewall: { ack_wait_ms: 20 } },
            inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
            revision: state.revision,
          };
        },
      },
      {
        method: "PUT",
        path: "/edges/e1",
        refuses: true,
        body: async (c: Call) => {
          await state.held;
          answered = true;
          if (state.refuse) return reply(409, { error: { code: "intent_changed", message: "Gateway changed elsewhere." } });
          state.stored = c.body as Record<string, unknown>;
          state.puts.push(state.stored);
          state.revision = `rev-saved-${state.puts.length}`;
          return { ok: true };
        },
      },
      { method: "GET", path: "/unifi/controllers", pure: true, body: [] },
      ...UNIFI_PAGE_ROUTES,
    ]);
    return state;
  }

  it("keeps a name and key changed elsewhere when only a setting was edited, without asking about the key", async () => {
    const core = gatewaySettings({ id: "e1", name: "Home gateway", key: FP_A, bundle_budget_mib: 64 });
    const { qc } = renderLive("/unifi-devices/e1/settings");
    const nameInput = await screen.findByLabelText("Gateway name");
    fireEvent.change(screen.getByLabelText("Bundles (MiB)"), { target: { value: "128" } });
    // A name and key typed back to their start, or the same key without padding, are not edits.
    fireEvent.change(nameInput, { target: { value: "Attic" } });
    fireEvent.change(nameInput, { target: { value: "Home gateway " } });
    fireEvent.change(screen.getByLabelText("Key fingerprint"), { target: { value: FP_A_NO_PAD } });

    // Someone else renames the gateway and replaces its key, and the page reads that before the save.
    core.stored = { ...core.stored, name: "Renamed elsewhere", key: FP_B };
    core.revision = "rev-2";
    await act(async () => {
      await qc.invalidateQueries();
    });

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Gateway changed elsewhere")).toBeInTheDocument();
    expect(screen.queryByText("Replace gateway key fingerprint?")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
    expect(core.puts).toEqual([{ id: "e1", name: "Renamed elsewhere", key: FP_B, bundle_budget_mib: 128 }]);
  });

  it("says that a new key is saved, and closes its dialog, before the gateway list is read again (#2913)", async () => {
    const core = gatewaySettings({ id: "e1", name: "Office gateway", key: FP_A });
    core.listAfter = new Promise(() => {});
    let read = () => {};
    core.settingsAfter = new Promise((done) => (read = done));
    renderLive("/unifi-devices/e1/settings");
    fireEvent.change(await screen.findByLabelText("Key fingerprint"), { target: { value: FP_B } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Replace key" }));
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(hasDraft(), "leaving now must not ask to discard what is saved").toBe(false);
    read();
    // The form goes on from what is saved now.
    await waitFor(() => expect(screen.queryByRole("button", { name: "Apply Changes" })).not.toBeInTheDocument());
    expect(screen.getByLabelText("Key fingerprint")).toHaveValue(FP_B);
    expect(screen.getByLabelText("Key fingerprint")).toBeEnabled();
  });

  it("says that settings are saved before they are read again, and takes no edit until then (#2913)", async () => {
    const core = gatewaySettings({ id: "e1", name: "Office gateway", key: FP_A });
    let read = () => {};
    core.settingsAfter = new Promise((done) => (read = done));
    renderLive("/unifi-devices/e1/settings");
    const name = await screen.findByLabelText("Gateway name");
    fireEvent.change(name, { target: { value: "Attic gateway" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
    expect(name).toHaveValue("Attic gateway");
    expect(name).toBeDisabled();
    read();
    await waitFor(() => expect(name).toBeEnabled());
    expect(name).toHaveValue("Attic gateway");
    expect(screen.queryByRole("button", { name: "Apply Changes" })).not.toBeInTheDocument();
  });

  it("says that a save is refused before the gateway list is read again (#2913)", async () => {
    const core = gatewaySettings({ id: "e1", name: "Office gateway", key: FP_A });
    core.refuse = true;
    core.listAfter = new Promise(() => {});
    renderLive("/unifi-devices/e1/settings");
    const name = await screen.findByLabelText("Gateway name");
    fireEvent.change(name, { target: { value: "Attic gateway" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Gateway changed elsewhere")).toBeInTheDocument();
    expect(name).toHaveValue("Attic gateway");
    expect(screen.queryByText("Gateway settings saved")).not.toBeInTheDocument();
  });

  it("takes no edit while a save from the conflict notice runs (#2055)", async () => {
    const core = gatewaySettings({ id: "e1", name: "Home gateway", key: FP_A });
    renderLive("/unifi-devices/e1/settings");
    const nameInput = await screen.findByLabelText("Gateway name");
    fireEvent.change(nameInput, { target: { value: "Attic" } });
    core.stored = { ...core.stored, bundle_budget_mib: 128 };
    core.revision = "rev-2";
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Gateway changed elsewhere")).toBeInTheDocument();

    let release!: () => void;
    core.held = new Promise<void>((resolve) => {
      release = resolve;
    });
    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(nameInput).toBeDisabled());
    expect(screen.getByLabelText("Bundles (MiB)")).toBeDisabled();
    release();
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
    await waitFor(() => expect(nameInput).toBeEnabled());
    expect(core.puts).toEqual([{ id: "e1", name: "Attic", key: FP_A, bundle_budget_mib: 128 }]);
  });

  it("asks about an edited key on overwrite against the key now stored, and keeps a name changed elsewhere", async () => {
    const core = gatewaySettings({ id: "e1", name: "Home gateway", key: FP_A });
    renderLive("/unifi-devices/e1/settings");
    fireEvent.change(await screen.findByLabelText("Key fingerprint"), { target: { value: FP_B } });
    core.stored = { ...core.stored, name: "Renamed elsewhere", key: FP_PEND_1_DISPLAY };
    core.revision = "rev-2";

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Replace key" }));
    expect(await screen.findByText("Gateway changed elsewhere")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(FP_PEND_1_DISPLAY)).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Replace key" }));
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
    expect(core.puts).toEqual([{ id: "e1", name: "Renamed elsewhere", key: FP_B }]);
  });

  it("takes a rename back as an edit after someone else saved the drafted name", async () => {
    const core = gatewaySettings({ id: "e1", name: "Home gateway", key: FP_A });
    const { qc } = renderLive("/unifi-devices/e1/settings");
    const nameInput = await screen.findByLabelText("Gateway name");
    fireEvent.change(nameInput, { target: { value: "Attic" } });
    core.stored = { ...core.stored, name: "Attic" };
    core.revision = "rev-2";
    await act(async () => {
      await qc.invalidateQueries();
    });
    await waitFor(() => expect(screen.queryByRole("button", { name: "Apply Changes" })).not.toBeInTheDocument());
    core.stored = { ...core.stored, bundle_budget_mib: 128 };
    core.revision = "rev-3";
    await act(async () => {
      await qc.invalidateQueries();
    });
    await waitFor(() => expect(screen.getByLabelText("Bundles (MiB)")).toHaveValue("128"));

    fireEvent.change(nameInput, { target: { value: "Home gateway" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
    expect(core.puts).toEqual([{ id: "e1", name: "Home gateway", key: FP_A, bundle_budget_mib: 128 }]);
  });

  it("asks about an edited key against the key it replaces, not one the page read meanwhile", async () => {
    const start = { id: "e1", name: " Home gateway", key: FP_A };
    const core = gatewaySettings(start);
    const { qc } = renderLive("/unifi-devices/e1/settings");
    fireEvent.change(await screen.findByLabelText("Key fingerprint"), { target: { value: FP_B } });
    // Removing the space around the stored name is an edit.
    fireEvent.change(screen.getByLabelText("Gateway name"), { target: { value: "Home gateway" } });
    core.stored = { ...start, key: FP_B };
    await act(async () => {
      await qc.invalidateQueries();
    });
    core.stored = start;

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(FP_A)).toBeInTheDocument();
    expect(core.puts).toEqual([]);
    fireEvent.click(within(dialog).getByRole("button", { name: "Replace key" }));
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
    expect(core.puts).toEqual([{ id: "e1", name: "Home gateway", key: FP_B }]);
  });

  it("keeps the gateway key confirmation closed over sign-in, including one a save in flight asks for after expiry, and keeps the draft (#1504)", async () => {
    const auth = expirableSession();
    let stored: Record<string, unknown> = { id: "e1", name: "Home gateway", key: FP_A, cache: { size_mib: 16 } };
    let revision = "rev-1";
    let failConflictOnce = false;
    let putCount = 0;
    // While set, reads of the gateway's settings wait for it: the overwrite's own read among them.
    let held: Promise<void> | null = null;
    let release = () => {};
    const resolvedView = () => ({
      stored,
      effective: { ...stored, auto_update: true, firewall: { ack_wait_ms: 20 } },
      inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
      revision,
    });

    mockApi([
      ...auth.routes,
      ...gatewayReadRoutes(() => stored),
      {
        method: "GET",
        path: "/edges/e1/resolved",
        pure: true,
        body: () => (held ? held.then(resolvedView) : resolvedView()),
      },
      {
        method: "PUT",
        path: "/edges/e1",
        refuses: true,
        body: (c: Call) => {
          putCount += 1;
          if (failConflictOnce) {
            failConflictOnce = false;
            revision = "rev-2";
            return reply(409, { error: { code: "intent_changed", message: "Gateway changed elsewhere." } });
          }
          stored = c.body as Record<string, unknown>;
          revision = `rev-${putCount + 2}`;
          return { ok: true };
        },
      },
      { method: "GET", path: "/unifi/controllers", pure: true, body: [] },
      ...UNIFI_PAGE_ROUTES,
    ]);

    renderLive("/unifi-devices/e1/settings");
    let gwSection = (await screen.findByLabelText("Gateway name")).closest("section") as HTMLElement;
    let nameInput = within(gwSection).getByLabelText("Gateway name");
    let keyInput = within(gwSection).getByLabelText("Key fingerprint");
    const findGateway = async () => {
      gwSection = (await screen.findByLabelText("Gateway name")).closest("section") as HTMLElement;
      nameInput = within(gwSection).getByLabelText("Gateway name");
      keyInput = within(gwSection).getByLabelText("Key fingerprint");
    };

    // 1. An open confirmation closes when the session expires and stays closed after signing in again.
    fireEvent.change(keyInput, { target: { value: FP_B } });
    fireEvent.click(within(gwSection).getByRole("button", { name: "Apply Changes" }));
    expect(within(await screen.findByRole("dialog")).getByText("Replace gateway key fingerprint?")).toBeInTheDocument();

    await auth.expire();
    expect(screen.queryByText("Replace gateway key fingerprint?")).not.toBeInTheDocument();

    await auth.signIn();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    await findGateway();
    expect(keyInput).toHaveValue(FP_B);
    expect(putCount).toBe(0);

    // 2. An overwrite whose read finishes while signed out writes nothing and draws nothing over sign-in.
    fireEvent.change(keyInput, { target: { value: FP_A } });
    fireEvent.change(nameInput, { target: { value: "Primary gateway" } });
    failConflictOnce = true;
    fireEvent.click(within(gwSection).getByRole("button", { name: "Apply Changes" }));
    expect(await within(gwSection).findByText("Gateway changed elsewhere")).toBeInTheDocument();
    expect(putCount).toBe(1);

    const hold = () => {
      held = new Promise<void>((resolve) => {
        release = () => {
          held = null;
          resolve();
        };
      });
    };
    hold();
    const overwrite = within(gwSection).getByRole("button", { name: "Save mine over it" });
    fireEvent.click(overwrite);
    await waitFor(() => expect(overwrite).toBeDisabled());

    await auth.expire();
    release();
    await waitFor(() => expect(overwrite).toBeEnabled());
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(document.activeElement).toBe(screen.getByLabelText("Password"));
    expect(putCount).toBe(1);

    await auth.signIn();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    await findGateway();
    expect(nameInput).toHaveValue("Primary gateway");
    expect(putCount).toBe(1);

    // 3. An overwrite whose read finishes only after the same account signed in again writes nothing either.
    hold();
    const retry = within(gwSection).getByRole("button", { name: "Save mine over it" });
    fireEvent.click(retry);
    await waitFor(() => expect(retry).toBeDisabled());
    await auth.expire();
    await auth.signIn();
    await findGateway();
    release();
    expect((await within(gwSection).findAllByText(/session ended before this was saved/)).length).toBeGreaterThan(0);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(nameInput).toHaveValue("Primary gateway");
    expect(putCount).toBe(1);

    // 4. Saving again in the same session writes the kept draft.
    fireEvent.click(within(gwSection).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(putCount).toBe(2));
    expect(stored).toMatchObject({ name: "Primary gateway", key: FP_A });
  });

  it("keeps the UniFi controller replacement confirmation closed over sign-in, including one an overwrite in flight asks for after expiry, and keeps the draft (#1504)", async () => {
    const auth = expirableSession();
    let controller: ControllerView = makeController({ url: "https://198.51.100.2", generation: "gen-1", updated_at: T0 });
    let controllerPutCount = 0;
    let lastPutBody: Record<string, unknown> | null = null;
    // While set, reads of the controllers wait for it: the overwrite's own read among them.
    let held: Promise<void> | null = null;
    let release = () => {};

    mockApi([
      ...auth.routes,
      {
        method: "GET",
        path: "/edges",
        pure: true,
        body: {
          items: [{ id: "e1", name: "Home gateway", key: FP_A, auto_update: true, firewall: { ack_wait_ms: 20 } }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/edges/pending", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges/e1/status", pure: true, body: { edge: "e1", name: "Home gateway", online: true, last_seen: T0, conditions: [], requests: [], events: [] } },
      {
        method: "GET",
        path: "/edges/e1/resolved",
        pure: true,
        body: {
          stored: { id: "e1", name: "Home gateway", key: FP_A },
          effective: { id: "e1", name: "Home gateway", key: FP_A, auto_update: true, firewall: { ack_wait_ms: 20 } },
          inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
          revision: "e-rev-1",
        },
      },
      {
        method: "GET",
        path: "/unifi/controllers",
        pure: true,
        body: () => (held ? held.then(() => [controller]) : [controller]),
      },
      {
        method: "PUT",
        path: "/unifi/controllers/e1",
        refuses: true,
        body: (c: Call) => {
          controllerPutCount += 1;
          // The first and third writes are refused; the others save what they send.
          if (controllerPutCount === 1 || controllerPutCount === 3) {
            return reply(409, { error: { code: "controller_changed", message: "The controller settings changed." } });
          }
          lastPutBody = c.body as Record<string, unknown>;
          controller = makeController({ url: String(lastPutBody.url), generation: "gen-2", updated_at: T1 });
          return controller;
        },
      },
      ...UNIFI_PAGE_ROUTES,
      ...CONTROLLER_FORM_ROUTES,
    ]);

    renderLive("/unifi-devices/e1/settings");
    // The controller section shows a loading placeholder under the same heading first: wait for its form.
    let urlInput = await screen.findByLabelText("Console URL");
    let ctlSection = urlInput.closest("section") as HTMLElement;
    const findController = async () => {
      urlInput = await screen.findByLabelText("Console URL");
      ctlSection = urlInput.closest("section") as HTMLElement;
    };
    await waitFor(() => expect(urlInput).toHaveValue("https://198.51.100.2"));

    // 1. An open confirmation closes when the session expires and stays closed after signing in again.
    fireEvent.change(urlInput, { target: { value: "https://198.51.100.3" } });
    fireEvent.click(within(ctlSection).getByRole("button", { name: "Save controller" }));
    expect(await screen.findByText("Change the console's address?")).toBeInTheDocument();

    await auth.expire();
    expect(screen.queryByText("Change the console's address?")).not.toBeInTheDocument();

    await auth.signIn();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    await findController();
    expect(urlInput).toHaveValue("https://198.51.100.3");
    expect(controllerPutCount).toBe(0);

    // 2. A confirmed overwrite whose read finds the confirmed controller unchanged, but only after the
    //    session ended and the same account signed in again, writes nothing and keeps the draft.
    fireEvent.click(within(ctlSection).getByRole("button", { name: "Save controller" }));
    fireEvent.click(await screen.findByRole("button", { name: "Change address" }));
    expect(await within(ctlSection).findByText("Controller changed elsewhere")).toBeInTheDocument();
    expect(controllerPutCount).toBe(1);

    // The refused write changed nothing, so the overwrite's read finds the controller it confirms.
    fireEvent.click(within(ctlSection).getByRole("button", { name: "Save mine over it" }));
    const replace = await screen.findByRole("button", { name: "Change address" });
    held = new Promise<void>((resolve) => {
      release = () => {
        held = null;
        resolve();
      };
    });
    fireEvent.click(replace);
    await waitFor(() => expect(replace).toBeDisabled());

    await auth.expire();
    expect(screen.queryByText("Change the console's address?")).not.toBeInTheDocument();
    await auth.signIn();
    await findController();
    const overwrite = within(ctlSection).getByRole("button", { name: "Save mine over it" });
    release();
    await waitFor(() => expect(overwrite).toBeEnabled());
    expect((await within(ctlSection).findAllByText(/session ended before this was saved/)).length).toBeGreaterThan(0);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.queryByText("Change the console's address?")).not.toBeInTheDocument();
    expect(urlInput).toHaveValue("https://198.51.100.3");
    expect(controllerPutCount).toBe(1);

    // 3. Saving again asks for a fresh confirmation, then writes the kept draft.
    fireEvent.click(within(ctlSection).getByRole("button", { name: "Save mine over it" }));
    fireEvent.click(await screen.findByRole("button", { name: "Change address" }));
    await waitFor(() => expect(controllerPutCount).toBe(2));
    expect(lastPutBody).toMatchObject({ url: "https://198.51.100.3" });

    await saveEnded();
    // 4. An overwrite whose read finds a newer controller only after the same account signed in again
    //    reports the ended session instead of asking to replace it.
    await findController();
    fireEvent.change(urlInput, { target: { value: "https://198.51.100.4" } });
    fireEvent.click(within(ctlSection).getByRole("button", { name: "Save controller" }));
    fireEvent.click(await screen.findByRole("button", { name: "Change address" }));
    await waitFor(() => expect(controllerPutCount).toBe(3));
    expect(await within(ctlSection).findByText("Controller changed elsewhere")).toBeInTheDocument();

    fireEvent.click(within(ctlSection).getByRole("button", { name: "Save mine over it" }));
    const replaceAgain = await screen.findByRole("button", { name: "Change address" });
    held = new Promise<void>((resolve) => {
      release = () => {
        held = null;
        resolve();
      };
    });
    fireEvent.click(replaceAgain);
    await waitFor(() => expect(replaceAgain).toBeDisabled());
    controller = makeController({ url: "https://198.51.100.7", generation: "gen-3", updated_at: "2026-12-19T10:20:00Z" });
    await auth.expire();
    await auth.signIn();
    await findController();
    const overwriteAgain = within(ctlSection).getByRole("button", { name: "Save mine over it" });
    release();
    await waitFor(() => expect(overwriteAgain).toBeEnabled());
    expect((await within(ctlSection).findAllByText(/session ended before this was saved/)).length).toBeGreaterThan(0);
    expect(screen.queryByText("Change the console's address?")).not.toBeInTheDocument();
    expect(urlInput).toHaveValue("https://198.51.100.4");
    expect(controllerPutCount).toBe(3);
  });

  /**
   * Gateway e1's controller (null before the first save), which refuses a write made from an older revision or
   * one that `refusal` forbids, with every accepted body.
   */
  function controllerSettings(controller: ControllerView | null = makeController()) {
    const state = { controller, puts: [] as unknown[], refusal: "", held: undefined as Promise<void> | undefined, read: undefined as Promise<void> | undefined };
    const stored = { id: "e1", name: "Home gateway", key: FP_A };
    mockApi([
      ...gatewayReadRoutes(() => stored),
      {
        method: "GET",
        path: "/edges/e1/resolved",
        pure: true,
        body: {
          stored,
          effective: { ...stored, auto_update: true, firewall: { ack_wait_ms: 20 } },
          inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
          revision: "rev-1",
        },
      },
      {
        method: "GET",
        path: "/unifi/controllers",
        pure: true,
        body: async () => {
          await state.read;
          return state.controller ? [state.controller] : [];
        },
      },
      {
        method: "PUT",
        path: "/unifi/controllers/e1",
        refuses: true,
        body: async (c: Call) => {
          await state.held;
          const now = state.controller;
          if (c.query.get("revision") !== (now ? `${now.generation}@${now.updated_at}` : "new")) {
            return reply(409, { error: { code: "controller_changed", message: "The controller settings changed." } });
          }
          if (state.refusal) return reply(422, { error: { code: "invalid", message: state.refusal } });
          const body = c.body as Partial<ControllerView>;
          state.puts.push(body);
          state.controller = makeController({ ...body, generation: `gen-saved-${state.puts.length}` });
          return state.controller;
        },
      },
      ...UNIFI_PAGE_ROUTES,
      { method: "GET", path: "/secrets", pure: true, body: { items: [{ name: "unifi-key" }, { name: "unifi-key-2" }] } },
      ...CONTROLLER_FORM_ROUTES,
    ]);
    return state;
  }

  it("puts only the controller fields edited here over a change made elsewhere, with trust store and pin as one", async () => {
    const core = controllerSettings();
    const pinA = "a".repeat(64);
    const pinB = "b".repeat(64);
    renderLive("/unifi-devices/e1/settings");
    const urlInput = await screen.findByLabelText("Console URL");
    const section = within(urlInput.closest("section") as HTMLElement);
    const pinInput = () => section.getByRole("textbox", { name: "Console certificate" });
    const saveOver = async (name: string) => {
      fireEvent.click(section.getByRole("button", { name: "Save mine over it" }));
      const dialog = within(await screen.findByRole("dialog"));
      return { dialog, replace: dialog.getByRole("button", { name }) };
    };

    // Only the URL is edited here; the key and the certificate trust change elsewhere.
    fireEvent.change(urlInput, { target: { value: "https://198.51.100.3" } });
    core.controller = makeController({
      api_key_secret: "unifi-key-2",
      trust_store: null,
      pin_sha256: pinB,
      generation: "gen-2",
      updated_at: T1,
    });
    fireEvent.click(section.getByRole("button", { name: "Save controller" }));
    fireEvent.click(await screen.findByRole("button", { name: "Change address" }));
    expect(await section.findByText("Controller changed elsewhere")).toBeInTheDocument();
    // The fields not edited here follow the controller as it is now.
    await waitFor(() => expect(pinInput()).toHaveValue(pinB));
    expect(urlInput).toHaveValue("https://198.51.100.3");
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

    const first = await saveOver("Change address");
    expect(first.dialog.getByText("unifi-key-2 → unifi-key-2")).toBeInTheDocument();
    expect(first.dialog.getByText("https://198.51.100.3")).toBeInTheDocument();
    fireEvent.click(first.replace);
    await waitFor(() => expect(core.puts).toHaveLength(1));
    expect(core.puts[0]).toEqual({
      url: "https://198.51.100.3",
      api_key_secret: "unifi-key-2",
      trust_store: null,
      pin_sha256: pinB,
      refresh_s: 300,
      max_age_s: 86400,
    });
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    await waitFor(() => expect(pinInput()).toBeEnabled());

    // Only the pin is edited here; elsewhere the URL changes and a trust store replaces the pin.
    fireEvent.change(pinInput(), { target: { value: pinA } });
    core.controller = makeController({ url: "https://198.51.100.9", generation: "gen-4", updated_at: T1 });
    fireEvent.click(section.getByRole("button", { name: "Save controller" }));
    fireEvent.click(await screen.findByRole("button", { name: "Replace controller" }));
    expect(await section.findByText("Controller changed elsewhere")).toBeInTheDocument();
    await waitFor(() => expect(urlInput).toHaveValue("https://198.51.100.9"));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

    fireEvent.click((await saveOver("Replace controller")).replace);
    await waitFor(() => expect(core.puts).toHaveLength(2));
    expect(core.puts[1]).toMatchObject({ url: "https://198.51.100.9", trust_store: null, pin_sha256: pinA });
  });

  it.each([["the first controller", null], ["a change of it", makeController()]])("edits from what was just saved while it is still read again: %s", async (_name, controller) => {
    const core = controllerSettings(controller);
    const field = await certificateField();
    fireEvent.change(field.urlInput, { target: { value: "https://198.51.100.3" } });
    if (!controller) {
      await pick(field.section.getByRole("combobox", { name: "API key secret name" }), "unifi-key");
      field.paste(PIN);
    }
    // From here on Core's list of controllers doesn't come.
    core.read = new Promise(() => {});
    field.save();
    if (controller) await field.confirm("Change address");
    await waitFor(() => expect(core.puts).toHaveLength(1));
    await saveEnded();
    expect(field.urlInput).toHaveValue("https://198.51.100.3");

    fireEvent.change(field.urlInput, { target: { value: "https://198.51.100.4" } });
    field.save();
    await field.confirm("Change address");
    await waitFor(() => expect(core.puts).toHaveLength(2));
    expect(core.puts[1]).toMatchObject({ url: "https://198.51.100.4" });
    expect(field.section.queryByText("Controller changed elsewhere")).toBeNull();
  });

  it("forgets a controller edit typed back to what is saved", async () => {
    const core = controllerSettings();
    const { qc } = renderLive("/unifi-devices/e1/settings");
    const urlInput = await screen.findByLabelText("Console URL");
    fireEvent.change(urlInput, { target: { value: "https://198.51.100.3" } });
    fireEvent.change(urlInput, { target: { value: "https://198.51.100.2" } });

    core.controller = makeController({ url: "https://198.51.100.9", generation: "gen-2", updated_at: T1 });
    await act(async () => {
      await qc.invalidateQueries();
    });
    await waitFor(() => expect(urlInput).toHaveValue("https://198.51.100.9"));

    // The next edit starts from the controller as it is now, so it saves without a conflict.
    fireEvent.change(urlInput, { target: { value: "https://198.51.100.4" } });
    fireEvent.click(screen.getByRole("button", { name: "Save controller" }));
    fireEvent.click(await screen.findByRole("button", { name: "Change address" }));
    await waitFor(() => expect(core.puts).toHaveLength(1));
    expect(core.puts[0]).toMatchObject({ url: "https://198.51.100.4", trust_store: "ca-1" });
  });

  async function pick(trigger: HTMLElement, name: string) {
    fireEvent.click(trigger);
    const option = await screen.findByRole("option", { name });
    fireEvent.pointerDown(option);
    fireEvent.mouseDown(option);
    fireEvent.click(option);
    await waitFor(() => expect(trigger).toHaveTextContent(name));
    await waitFor(() => expect(trigger).toHaveAttribute("aria-expanded", "false"));
  }

  /** The console certificate's field, on a page that shows the settings of gateway e1. */
  async function certificateField() {
    renderLive("/unifi-devices/e1/settings");
    const urlInput = await screen.findByLabelText("Console URL");
    const section = within(urlInput.closest("section") as HTMLElement);
    return {
      section,
      urlInput,
      pem: () => section.getByRole("textbox", { name: "Console certificate" }),
      store: () => section.getByRole("combobox", { name: "Console certificate" }),
      side: (name: "PEM" | "CA") => section.getByRole("button", { name }),
      paste: (value: string) =>
        fireEvent.change(section.getByRole("textbox", { name: "Console certificate" }), { target: { value } }),
      choose: (name: string) => pick(section.getByRole("combobox", { name: "Console certificate" }), name),
      offered: async () => {
        const trigger = section.getByRole("combobox", { name: "Console certificate" });
        fireEvent.click(trigger);
        const last = await screen.findByRole("option", { name: "+ Create trust store" });
        const list = last.closest('[role="listbox"]') as HTMLElement;
        const names = within(list).getAllByRole("option").map((o) => o.textContent);
        fireEvent.keyDown(last, { key: "Escape" });
        await waitFor(() => expect(trigger).toHaveAttribute("aria-expanded", "false"));
        return names;
      },
      save: () => fireEvent.click(section.getByRole("button", { name: "Save controller" })),
      confirm: async (name = "Replace controller") => fireEvent.click(await screen.findByRole("button", { name })),
    };
  }

  const PIN = "ab".repeat(32);
  const CERT_DER = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);
  const CERT_PEM = `-----BEGIN CERTIFICATE-----\n${btoa(String.fromCharCode(...CERT_DER))}\n-----END CERTIFICATE-----\n`;

  it("asks a new controller for a certificate first, and saves neither side empty", async () => {
    const core = controllerSettings(null);
    const field = await certificateField();
    expect(field.side("PEM")).toHaveAttribute("aria-pressed", "true");
    expect(field.pem()).toHaveValue("");
    fireEvent.change(field.urlInput, { target: { value: "https://198.51.100.2" } });
    await pick(field.section.getByRole("combobox", { name: "API key secret name" }), "unifi-key");

    field.save();
    expect(await field.section.findByText(/Paste the console's certificate or its SHA-256 fingerprint/)).toBeInTheDocument();
    fireEvent.click(field.side("CA"));
    expect(field.section.queryByText(/Paste the console's certificate or its/)).not.toBeInTheDocument();
    expect(await field.offered()).toEqual(["Select a trust store", "Private CA", "+ Create trust store"]);
    field.save();
    expect(await field.section.findByText("Select a trust store.")).toBeInTheDocument();
    expect(core.puts).toEqual([]);

    await field.choose("Private CA");
    field.save();
    await waitFor(() => expect(core.puts).toHaveLength(1));
    expect(core.puts[0]).toMatchObject({ trust_store: "ca-1", pin_sha256: null });
  });

  it("takes a fingerprint with colons or a certificate, shows what it will save, and refuses anything else", async () => {
    const core = controllerSettings(makeController({ trust_store: null, pin_sha256: PIN }));
    const field = await certificateField();
    expect(field.pem()).toHaveValue(PIN);
    expect(field.section.getByText("The saved certificate, as its SHA-256 fingerprint.")).toBeInTheDocument();

    field.paste("ab:cd");
    field.save();
    expect(await field.section.findByText(/Enter a 64-character hexadecimal SHA-256 fingerprint/)).toBeInTheDocument();
    field.paste("-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----");
    expect(await field.section.findByText(/Paste a single PEM certificate/)).toBeInTheDocument();
    expect(core.puts).toEqual([]);

    field.paste(Array(32).fill("CD").join(":"));
    field.save();
    await field.confirm();
    await waitFor(() => expect(core.puts).toHaveLength(1));
    expect(core.puts[0]).toMatchObject({ trust_store: null, pin_sha256: "cd".repeat(32) });
    await waitFor(() => expect(field.pem()).toHaveValue("cd".repeat(32)));
    await waitFor(() => expect(field.pem()).toBeEnabled());

    field.paste(CERT_PEM);
    const shown = (await field.section.findByText(/^Saved as its SHA-256 fingerprint:/)).querySelector("code")?.textContent;
    expect(shown).toMatch(/^[0-9a-f]{64}$/);
    field.save();
    await field.confirm();
    await waitFor(() => expect(core.puts).toHaveLength(2));
    expect(core.puts[1]).toMatchObject({ trust_store: null, pin_sha256: shown });
  });

  it("drops a paste with a private key at once and keeps what was there", async () => {
    const core = controllerSettings(makeController({ trust_store: null, pin_sha256: PIN }));
    const field = await certificateField();
    field.paste(`${CERT_PEM}-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n`);
    expect(field.section.getByText(/holds a private key, so it was discarded/)).toBeInTheDocument();
    expect(field.pem()).toHaveValue(PIN);
    expect(field.section.queryByRole("button", { name: "Save controller" })).not.toBeInTheDocument();
    field.paste(CERT_PEM);
    expect(field.section.queryByText(/holds a private key/)).not.toBeInTheDocument();
    expect(core.puts).toEqual([]);
  });

  it("refuses to save once after a key was discarded, and then saves with the certificate that was there", async () => {
    const core = controllerSettings(makeController({ trust_store: null, pin_sha256: PIN }));
    const field = await certificateField();
    field.paste("-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n");
    // The message is about the PEM side, and comes back with it.
    fireEvent.click(field.side("CA"));
    expect(field.section.queryByText(/holds a private key/)).not.toBeInTheDocument();
    fireEvent.click(field.side("PEM"));
    fireEvent.change(field.urlInput, { target: { value: "http://198.51.100.9" } });
    field.save();
    expect(await field.section.findByText(/holds a private key, so it was discarded/)).toBeInTheDocument();
    field.save();
    const wrongUrl = await field.section.findByText(/^Console URL must be https/);
    // Refused for a key again, the form keeps what it said of another field.
    field.paste("-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n");
    field.save();
    expect(await field.section.findByText(/holds a private key, so it was discarded/)).toBeInTheDocument();
    expect(wrongUrl).toBeInTheDocument();

    fireEvent.change(field.urlInput, { target: { value: "https://198.51.100.9" } });
    field.save();
    await field.confirm("Change address");
    await waitFor(() => expect(core.puts).toHaveLength(1));
    expect(core.puts[0]).toMatchObject({ url: "https://198.51.100.9", pin_sha256: PIN });
  });

  it("brings back what was entered on the other side, and saves only the chosen one", async () => {
    const core = controllerSettings(makeController({ trust_store: null, pin_sha256: PIN }));
    const field = await certificateField();
    const other = "ef".repeat(32);
    field.paste(other);
    fireEvent.click(field.side("CA"));
    // Switching alone saves nothing: without a store Core would fall back to the public authorities.
    field.save();
    expect(await field.section.findByText("Select a trust store.")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    await field.choose("Private CA");
    fireEvent.click(field.side("PEM"));
    expect(field.pem()).toHaveValue(other);
    fireEvent.click(field.side("CA"));
    expect(field.store()).toHaveTextContent("Private CA");

    field.save();
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.getByText(`Certificate ${PIN.slice(0, 12)}… → ca-1`)).toBeInTheDocument();
    await field.confirm();
    await waitFor(() => expect(core.puts).toHaveLength(1));
    expect(core.puts[0]).toMatchObject({ trust_store: "ca-1", pin_sha256: null });
  });

  it("goes back to the saved certificate on Cancel, and on switching there and back without an entry", async () => {
    controllerSettings(makeController({ trust_store: null, pin_sha256: PIN }));
    const field = await certificateField();
    fireEvent.click(field.side("CA"));
    fireEvent.click(field.side("PEM"));
    expect(field.pem()).toHaveValue(PIN);
    expect(field.section.queryByRole("button", { name: "Save controller" })).not.toBeInTheDocument();

    fireEvent.click(field.side("CA"));
    await field.choose("Private CA");
    fireEvent.click(field.section.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(field.pem()).toHaveValue(PIN));
    fireEvent.click(field.side("CA"));
    expect(field.store()).toHaveTextContent("Select a trust store");
  });

  it("keeps a controller saved with the public authorities, and offers them to no other", async () => {
    const core = controllerSettings(makeController({ trust_store: null, pin_sha256: null }));
    const field = await certificateField();
    expect(field.side("CA")).toHaveAttribute("aria-pressed", "true");
    expect(field.store()).toHaveTextContent("Public certificate authorities");
    expect(field.section.queryByRole("button", { name: "Save controller" })).not.toBeInTheDocument();
    await field.choose("Private CA");
    expect(await field.offered()).toContain("Public certificate authorities");
    fireEvent.click(field.side("PEM"));
    fireEvent.change(field.urlInput, { target: { value: "https://198.51.100.3" } });
    field.save();
    expect(await field.section.findByText(/Paste the console's certificate or its SHA-256 fingerprint/)).toBeInTheDocument();
    fireEvent.click(field.side("CA"));
    await field.choose("Public certificate authorities");
    field.save();
    await field.confirm("Change address");
    await waitFor(() => expect(core.puts).toHaveLength(1));
    expect(core.puts[0]).toMatchObject({ url: "https://198.51.100.3", trust_store: null, pin_sha256: null });

    await waitFor(() => expect(field.store()).toBeEnabled());
    await field.choose("Private CA");
    field.save();
    await field.confirm();
    await waitFor(() => expect(core.puts).toHaveLength(2));
    await waitFor(() => expect(field.store()).toBeEnabled());
    expect(await field.offered()).not.toContain("Public certificate authorities");
  });

  it("leaves a certificate changed elsewhere alone when only the other side was tried here", async () => {
    const core = controllerSettings(makeController({ trust_store: null, pin_sha256: PIN }));
    const field = await certificateField();
    fireEvent.click(field.side("CA"));
    await field.choose("Private CA");
    fireEvent.click(field.side("PEM"));
    fireEvent.change(field.urlInput, { target: { value: "https://198.51.100.3" } });
    const elsewhere = "12".repeat(32);
    core.controller = makeController({ trust_store: null, pin_sha256: elsewhere, generation: "gen-2", updated_at: T1 });
    field.save();
    await field.confirm("Change address");
    expect(await field.section.findByText("Controller changed elsewhere")).toBeInTheDocument();
    await waitFor(() => expect(field.pem()).toHaveValue(elsewhere));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    fireEvent.click(field.section.getByRole("button", { name: "Save mine over it" }));
    await field.confirm("Change address");
    await waitFor(() => expect(core.puts).toHaveLength(1));
    expect(core.puts[0]).toMatchObject({ url: "https://198.51.100.3", trust_store: null, pin_sha256: elsewhere });
  });

  it("shows Core's refusal at the certificate on either side", async () => {
    const core = controllerSettings();
    const field = await certificateField();
    core.refusal = 'trust_store: no trust store "ca-1"';
    fireEvent.change(field.urlInput, { target: { value: "https://198.51.100.3" } });
    field.save();
    await field.confirm("Change address");
    expect(await field.section.findByText('no trust store "ca-1"')).toHaveClass("field-error");
    await waitFor(() => expect(field.side("PEM")).toBeEnabled());

    fireEvent.click(field.side("PEM"));
    expect(field.section.queryByText('no trust store "ca-1"')).not.toBeInTheDocument();
    field.paste(PIN);
    core.refusal = "pin_sha256: 64 lowercase hex digits";
    field.save();
    await field.confirm();
    expect(await field.section.findByText("64 lowercase hex digits")).toHaveClass("field-error");
    expect(core.puts).toEqual([]);
  });

  it("locks the certificate while a save runs, and setting search finds it on either side", async () => {
    const core = controllerSettings();
    let release = () => {};
    core.held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const field = await certificateField();
    const form = field.urlInput.closest("section") as HTMLElement;
    const { field: name } = resolveLiveSettingTarget("unifi", "e1", "console-certificate")!;
    expect(revealSetting(form, name)).toBe(true);
    expect(field.store()).toHaveFocus();
    fireEvent.click(field.side("PEM"));
    expect(revealSetting(form, name)).toBe(true);
    expect(field.pem()).toHaveFocus();

    field.paste(PIN);
    // The confirmation stays open over the form until Core has answered.
    const [pem, ca] = [field.pem(), field.side("CA")];
    field.save();
    await field.confirm();
    await waitFor(() => expect(pem).toBeDisabled());
    expect(ca).toBeDisabled();
    release();
    await waitFor(() => expect(field.pem()).toBeEnabled());
    expect(core.puts).toHaveLength(1);
  });

  it("handles gateway and controller conflict retries, validation errors, failed reloads, and prevents unhandled rejections or duplicate writes (#1220)", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (e: PromiseRejectionEvent) => {
      e.preventDefault();
      unhandled.push(e.reason);
    };
    window.addEventListener("unhandledrejection", onUnhandled);

    try {
      let edgeStored: Record<string, unknown> = {
        id: "e1",
        name: "Home gateway",
        key: FP_A,
        cache: { size_mib: 32 },
      };
      let edgeRev = "e-rev-1";
      let failResolvedRead = false;
      let edgePutMode: "ok" | "500" | "409" | "hold" = "ok";
      const edgePutGate: { release: (() => void) | null } = { release: null };
      let edgePutCount = 0;

      let controller: ControllerView = makeController({ url: "https://198.51.100.2", generation: "gen-1", updated_at: T0 });
      let failControllerRead = false;
      let controllerPutMode: "ok" | "500" | "409" = "409";
      let controllerPutCount = 0;

      mockApi([
        {
          method: "GET",
          path: "/edges",
          pure: true,
          body: () => ({
            items: [{ id: "e1", name: edgeStored.name, key: FP_A, auto_update: true, firewall: { ack_wait_ms: 20 } }],
            next_cursor: null,
          }),
        },
        { method: "GET", path: "/edges/pending", pure: true, body: { items: [], next_cursor: null } },
        { method: "GET", path: "/edges/e1/status", pure: true, body: { edge: "e1", name: "Home gateway", online: true, last_seen: T0, conditions: [], requests: [], events: [] } },
        {
          method: "GET",
          path: "/edges/e1/resolved",
          refuses: true,
          body: () => {
            if (failResolvedRead) {
              return reply(500, { error: { code: "internal", message: "Resolved read failed" } });
            }
            return {
              stored: edgeStored,
              effective: { ...edgeStored, auto_update: true, firewall: { ack_wait_ms: 20 } },
              inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
              revision: edgeRev,
            };
          },
        },
        {
          method: "PUT",
          path: "/edges/e1",
          refuses: true,
          body: async (c: Call) => {
            edgePutCount += 1;
            if (edgePutMode === "hold") {
              await new Promise<void>((resolve) => {
                edgePutGate.release = resolve;
              });
            }
            if (edgePutMode === "500") {
              return reply(500, { error: { code: "internal", message: "Core offline during overwrite" } });
            }
            if (edgePutMode === "409") {
              edgeRev = "e-rev-3";
              return reply(409, { error: { code: "intent_changed", message: "Another edit landed first." } });
            }
            edgeStored = c.body as Record<string, unknown>;
            edgeRev = `e-rev-saved-${edgePutCount}`;
            return { ok: true };
          },
        },
        {
          method: "GET",
          path: "/unifi/controllers",
          refuses: true,
          body: () => {
            if (failControllerRead) {
              return reply(500, { error: { code: "internal", message: "Controller read failed" } });
            }
            return [controller];
          },
        },
        {
          method: "PUT",
          path: "/unifi/controllers/e1",
          refuses: true,
          body: (c: Call) => {
            controllerPutCount += 1;
            if (controllerPutMode === "409") {
              controller = makeController({ url: "https://198.51.100.9", generation: "gen-2", updated_at: T1 });
              return reply(409, { error: { code: "controller_changed", message: "The controller settings changed." } });
            }
            if (controllerPutMode === "500") {
              return reply(500, { error: { code: "internal", message: "Controller write failed" } });
            }
            const body = c.body as Record<string, unknown>;
            controller = makeController({
              url: String(body.url),
              api_key_secret: String(body.api_key_secret),
              trust_store: (body.trust_store as string | null) ?? null,
              pin_sha256: (body.pin_sha256 as string | null) ?? null,
              refresh_s: Number(body.refresh_s),
              max_age_s: Number(body.max_age_s),
              generation: "gen-3",
              updated_at: "2026-12-19T10:10:00Z",
            });
            return controller;
          },
        },
        { method: "GET", path: "/unifi/status", pure: true, body: { edges: [] } },
        { method: "GET", path: "/unifi/network-policies", pure: true, body: [] },
        { method: "GET", path: "/unifi/devices", pure: true, body: [] },
        { method: "GET", path: "/unifi/writes", pure: true, body: [] },
        { method: "GET", path: "/secrets", pure: true, body: { items: [{ name: "unifi-key" }] } },
        { method: "GET", path: "/trust-stores", pure: true, body: { items: [{ id: "ca-1", name: "Private CA" }], next_cursor: null } },
      ]);

      renderLive("/unifi-devices/e1/settings");
      const gwSection = (await screen.findByLabelText("Gateway name")).closest("section") as HTMLElement;
      const gwName = within(gwSection).getByLabelText("Gateway name");

      // Trigger initial conflict via changed revision before Apply Changes.
      edgeRev = "e-rev-2";
      edgeStored = { ...edgeStored, name: "Remote gateway" };
      fireEvent.change(gwName, { target: { value: "My gateway" } });
      fireEvent.click(within(gwSection).getByRole("button", { name: "Apply Changes" }));
      expect(await within(gwSection).findByText("Gateway changed elsewhere")).toBeInTheDocument();

      // Invalid field on overwrite shows regular save feedback and sends no PUT.
      fireEvent.change(gwName, { target: { value: "   " } });
      fireEvent.click(within(gwSection).getByRole("button", { name: "Save mine over it" }));
      expect(await within(gwSection).findByText("Gateway name is required.")).toBeInTheDocument();
      expect(within(gwSection).getByText("Fix the highlighted fields before saving.")).toBeInTheDocument();
      expect(edgePutCount).toBe(0);

      // Failed overwrite (500) surfaces error visibly and preserves draft.
      fireEvent.change(gwName, { target: { value: "My gateway" } });
      edgePutMode = "500";
      fireEvent.click(within(gwSection).getByRole("button", { name: "Save mine over it" }));
      expect(await within(gwSection).findByText(/Core offline during overwrite/i)).toBeInTheDocument();
      expect(gwName).toHaveValue("My gateway");

      // Second conflict keeps conflict banner & draft.
      edgePutMode = "409";
      fireEvent.click(within(gwSection).getByRole("button", { name: "Save mine over it" }));
      expect((await within(gwSection).findAllByText(/Another edit landed first/i)).length).toBeGreaterThanOrEqual(1);
      expect(gwName).toHaveValue("My gateway");

      // Prevent duplicate writes while overwrite is in flight.
      edgePutMode = "hold";
      const beforeHold = edgePutCount;
      fireEvent.click(within(gwSection).getByRole("button", { name: "Save mine over it" }));
      await waitFor(() => expect(edgePutCount).toBe(beforeHold + 1));
      fireEvent.click(within(gwSection).getByRole("button", { name: "Save mine over it" }));
      expect(edgePutCount).toBe(beforeHold + 1);
      edgePutMode = "ok";
      edgePutGate.release?.();
      expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
      expect(edgeStored.cache).toEqual({ size_mib: 32 });

      // Failed Reload keeps draft instead of presenting a stale draft as current; successful Reload fetches latest.
      edgeRev = "e-rev-remote";
      edgeStored = { ...edgeStored, name: "Latest on Core" };
      fireEvent.change(gwName, { target: { value: "Unsaved edit" } });
      fireEvent.click(within(gwSection).getByRole("button", { name: "Apply Changes" }));
      expect(await within(gwSection).findByText("Gateway changed elsewhere")).toBeInTheDocument();

      failResolvedRead = true;
      fireEvent.click(within(gwSection).getByRole("button", { name: "Reload" }));
      expect(await within(gwSection).findByText(/Could not reload latest gateway settings/i)).toBeInTheDocument();
      expect(gwName).toHaveValue("Unsaved edit");

      failResolvedRead = false;
      fireEvent.click(within(gwSection).getByRole("button", { name: "Reload" }));
      await waitFor(() => expect(gwName).toHaveValue("Latest on Core"));

      // Controller settings: initial 409, invalid field on overwrite, 500, second 409, failed reload, reload, and retry.
      const ctlSection = screen.getByRole("heading", { name: "UniFi controller" }).closest("section") as HTMLElement;
      const urlInput = within(ctlSection).getByLabelText("Console URL");
      fireEvent.change(urlInput, { target: { value: "https://198.51.100.3" } });
      fireEvent.click(within(ctlSection).getByRole("button", { name: "Save controller" }));
      fireEvent.click(await screen.findByRole("button", { name: "Change address" }));
      expect(await within(ctlSection).findByText("Controller changed elsewhere")).toBeInTheDocument();

      fireEvent.change(urlInput, { target: { value: "   " } });
      const putsBeforeInvalid = controllerPutCount;
      fireEvent.click(within(ctlSection).getByRole("button", { name: "Save mine over it" }));
      expect(await within(ctlSection).findByText("Enter the UniFi console HTTPS URL.")).toBeInTheDocument();
      expect(controllerPutCount).toBe(putsBeforeInvalid);

      fireEvent.change(urlInput, { target: { value: "https://198.51.100.3" } });
      controllerPutMode = "500";
      fireEvent.click(within(ctlSection).getByRole("button", { name: "Save mine over it" }));
      fireEvent.click(await screen.findByRole("button", { name: "Change address" }));
      expect(await within(ctlSection).findByText(/Controller write failed/i)).toBeInTheDocument();
      expect(urlInput).toHaveValue("https://198.51.100.3");

      // Second conflict on overwrite.
      controllerPutMode = "409";
      fireEvent.click(within(ctlSection).getByRole("button", { name: "Save mine over it" }));
      fireEvent.click(await screen.findByRole("button", { name: "Change address" }));
      expect(await within(ctlSection).findByText("Controller changed elsewhere")).toBeInTheDocument();

      // Failed Reload keeps draft; successful Reload loads latest controller from Core.
      failControllerRead = true;
      fireEvent.click(within(ctlSection).getByRole("button", { name: "Reload" }));
      expect(await within(ctlSection).findByText(/Could not reload latest controller settings/i)).toBeInTheDocument();
      expect(urlInput).toHaveValue("https://198.51.100.3");

      failControllerRead = false;
      fireEvent.click(within(ctlSection).getByRole("button", { name: "Reload" }));
      await waitFor(() => expect(urlInput).toHaveValue("https://198.51.100.9"));

      // Successful save after reload.
      controllerPutMode = "ok";
      fireEvent.change(urlInput, { target: { value: "https://198.51.100.4" } });
      fireEvent.click(within(ctlSection).getByRole("button", { name: "Save controller" }));
      fireEvent.click(await screen.findByRole("button", { name: "Change address" }));
      expect(await screen.findByText("UniFi controller saved")).toBeInTheDocument();

      expect(unhandled).toEqual([]);
    } finally {
      window.removeEventListener("unhandledrejection", onUnhandled);
    }
  });

  it("blocks deletion with dirty gateway or controller edits, reports unknown/failed/active redirect and cleanup states accurately, hides Dismiss for still_owned markers, and invalidates dependent caches on delete (#1221)", async () => {
    let failReads = true;
    let failDelete = true;
    let policies: PolicyRow[] = [];
    let unifiEdges: UnifiEdgeStatus[] = [];
    let edgeExists = true;
    const deletedEdges: string[] = [];
    const dismissedMarkers: string[] = [];

    const api = mockApi([
      {
        method: "GET",
        path: "/edges",
        pure: true,
        body: () => ({
          items: edgeExists
            ? [
                {
                  id: "e1",
                  name: "Offline gateway",
                  key: FP_A,
                  auto_update: true,
                  firewall: { ack_wait_ms: 20 },
                  status: { edge: "e1", online: false, last_seen: T0, conditions: [] },
                },
              ]
            : [],
          next_cursor: null,
        }),
      },
      { method: "GET", path: "/edges/pending", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/edges/e1/status",
        refuses: true,
        body: () =>
          edgeExists
            ? { edge: "e1", name: "Offline gateway", online: false, last_seen: T0, conditions: [], requests: [], events: [] }
            : reply(404, { error: { code: "not_found", message: "no edge" } }),
      },
      {
        method: "GET",
        path: "/edges/e1/resolved",
        refuses: true,
        body: () =>
          edgeExists
            ? {
                stored: { id: "e1", name: "Offline gateway", key: FP_A },
                effective: { id: "e1", name: "Offline gateway", key: FP_A, auto_update: true, firewall: { ack_wait_ms: 20 } },
                inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
                revision: "rev-1",
              }
            : reply(404, { error: { code: "not_found", message: "no edge" } }),
      },
      {
        method: "GET",
        path: "/unifi/network-policies",
        refuses: true,
        body: () =>
          failReads
            ? reply(500, { error: { code: "internal", message: "Policies unavailable" } })
            : policies,
      },
      {
        method: "GET",
        path: "/unifi/status",
        refuses: true,
        body: () =>
          failReads
            ? reply(500, { error: { code: "internal", message: "Status unavailable" } })
            : { edges: unifiEdges },
      },
      { method: "GET", path: "/unifi/controllers", pure: true, body: () => [makeController()] },
      { method: "GET", path: "/unifi/devices", pure: true, body: [] },
      { method: "GET", path: "/unifi/writes", pure: true, body: [] },
      { method: "GET", path: "/secrets", pure: true, body: { items: [{ name: "unifi-key" }] } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [{ id: "ca-1", name: "CA 1" }], next_cursor: null } },
      {
        method: "DELETE",
        path: /^\/unifi\/network-policies\/cleanup\/([^/]+)$/,
        body: (c: Call) => {
          dismissedMarkers.push(c.path.split("/").pop() ?? "");
          return {};
        },
      },
      {
        method: "DELETE",
        path: "/edges/e1",
        refuses: true,
        body: () => {
          if (failDelete) {
            failDelete = false;
            return reply(500, { error: { code: "internal", message: "Delete failed temporarily" } });
          }
          deletedEdges.push("e1");
          edgeExists = false;
          return { ok: true };
        },
      },
    ]);

    const { qc } = renderLive("/unifi-devices/e1/settings");
    const gwName = await screen.findByLabelText("Gateway name");

    // 1. Dirty gateway settings blocks deletion before any DELETE is sent.
    fireEvent.change(gwName, { target: { value: "Dirty name" } });
    fireEvent.click(screen.getByRole("button", { name: "Delete gateway" }));
    let dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Unsaved changes")).toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: "Delete gateway" })).not.toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Close dialog" }));
    fireEvent.click(within(gwName.closest("section") as HTMLElement).getByRole("button", { name: "Cancel" }));

    // 2. Dirty controller settings also blocks deletion.
    const urlInput = await screen.findByLabelText("Console URL");
    fireEvent.change(urlInput, { target: { value: "https://198.51.100.77" } });
    fireEvent.click(screen.getByRole("button", { name: "Delete gateway" }));
    dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Unsaved changes")).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Close dialog" }));
    fireEvent.click(within(urlInput.closest("section") as HTMLElement).getByRole("button", { name: "Cancel" }));
    expect(deletedEdges).toEqual([]);

    // 3. Failed policy and status reads show Unknown + warning (never "None" / "No active lease").
    fireEvent.click(screen.getByRole("button", { name: "Delete gateway" }));
    dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/Unknown \(could not load network policies\)/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/Unknown \(could not load UniFi status\)/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/Redirect, cleanup, or lease status could not be verified/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/currently offline/i)).toBeInTheDocument();

    // 4. Retry succeeds with active redirects, conflict, owned cleanup, and dismissible unproven cleanup.
    failReads = false;
    policies = [
      makePolicyRow({
        nat: [
          { state: "verified", family: "ipv4", generation: "gen-1" },
          { state: "conflict", family: "ipv6", generation: "gen-1", error: { code: "conflict", detail: "admin rule" } },
          {
            state: "cleanup_pending",
            family: "ipv4",
            generation: "gen-1",
            marker: "m-still-owned",
            error: { code: "remove_pending", detail: "Picket removes it" },
          },
          {
            state: "cleanup_pending",
            family: "ipv6",
            generation: "gen-1",
            marker: "m-unproven",
            error: { code: "unproven", detail: "not found on controller" },
          },
        ],
      }),
    ];
    unifiEdges = [makeUnifiEdgeStatus({ lease_expires_at: "2026-12-20T10:00:00Z" })];
    fireEvent.click(within(dialog).getByRole("button", { name: "Retry status reads" }));
    expect(await within(dialog).findByText(/Home LAN \(IPV4 verified, IPV6 conflict\)/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/IPV4 cleanup pending · remove_pending/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/IPV6 cleanup pending · unproven/i)).toBeInTheDocument();

    // Close dialog and check Pending NAT cleanup section: only unproven marker has Dismiss button.
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    const cleanupSection = screen.getByRole("heading", { name: "Pending NAT cleanup" }).closest("section") as HTMLElement;
    expect(within(cleanupSection).getByText("Removing automatically")).toBeInTheDocument();
    const dismissButtons = within(cleanupSection).getAllByRole("button", { name: "Dismiss cleanup record" });
    expect(dismissButtons).toHaveLength(1);
    fireEvent.click(dismissButtons[0]!);
    const dismissDialog = await screen.findByRole("dialog");
    fireEvent.click(within(dismissDialog).getByRole("button", { name: "Dismiss record" }));
    await waitFor(() => expect(dismissedMarkers).toEqual(["m-unproven"]));

    // Seed dependent caches so we verify useDeleteEdge invalidates them while keeping historical logs.
    qc.setQueryData(["references", "secret", "unifi-key"], { used_by: [{ kind: "edge", id: "e1" }], uses: [] });
    qc.setQueryData(["diagnostics", "sources"], { sources: [{ kind: "edge", id: "e1" }] });
    qc.setQueryData(["allow-grants", { edge: "e1" }], { items: [] });
    qc.setQueryData(["temp-allows", "active", "e1", undefined], []);
    qc.setQueryData(["logs", "list", { edge: "e1" }], { pages: [{ items: [] }], pageParams: [undefined] });
    const invalidateSpy = vi.spyOn(qc, "invalidateQueries");

    // Failed delete keeps user on /unifi/e1/settings; retrying succeeds and navigates to /unifi.
    fireEvent.click(screen.getByRole("button", { name: "Delete gateway" }));
    dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete gateway" }));
    expect(await within(dialog).findByText(/Delete failed temporarily/i)).toBeInTheDocument();
    expect(window.location.pathname).toBe("/unifi-devices/e1/settings");

    fireEvent.click(within(dialog).getByRole("button", { name: "Delete gateway" }));
    expect(await screen.findByText("Gateway deleted")).toBeInTheDocument();
    await waitFor(() => expect(window.location.pathname).toBe("/unifi-devices"));
    expect(deletedEdges).toEqual(["e1"]);

    const invalidatedKeys = invalidateSpy.mock.calls.map((args) => JSON.stringify(args[0]?.queryKey));
    expect(invalidatedKeys).toContain(JSON.stringify(["edges"]));
    expect(invalidatedKeys).toContain(JSON.stringify(["unifi"]));
    expect(invalidatedKeys).toContain(JSON.stringify(["references"]));
    expect(invalidatedKeys).toContain(JSON.stringify(["config", "secrets"]));
    expect(invalidatedKeys).toContain(JSON.stringify(["diagnostics", "sources"]));
    expect(invalidatedKeys).toContain(JSON.stringify(["allow-grants"]));
    expect(invalidatedKeys).toContain(JSON.stringify(["temp-allows"]));
    expect(invalidatedKeys).not.toContain(JSON.stringify(["logs"]));
    expect(api.calls.some((c) => c.method === "DELETE" && c.path === "/edges/e1")).toBe(true);
  });

  it("distinguishes missing gateways and unavailable controller, secret, trust store, pending key, and device reads from empty config (#1222)", async () => {
    let edges: Record<string, unknown>[] = [
      { id: "e1", name: "Home gateway", key: FP_A, status: { edge: "e1", online: true, last_seen: T0, conditions: [] } },
    ];
    let controllersFail = true;
    let secretsFail = true;
    let storesFail = true;
    let pendingFail = true;
    let devicesFail = true;
    let controllers: ControllerView[] = [];

    const routes: Route[] = [
      { method: "GET", path: "/edges", pure: true, body: () => ({ items: edges, next_cursor: null }) },
      {
        method: "GET",
        path: "/edges/pending",
        refuses: true,
        body: () =>
          pendingFail
            ? reply(500, { error: { code: "internal", message: "Pending keys unavailable" } })
            : { items: [], next_cursor: null },
      },
      {
        method: "GET",
        path: "/unifi/devices",
        refuses: true,
        body: () =>
          devicesFail ? reply(500, { error: { code: "internal", message: "Devices unavailable" } }) : [],
      },
      {
        method: "GET",
        path: /^\/edges\/([^/]+)\/status$/,
        refuses: true,
        body: (c: Call) => {
          const id = c.path.slice("/edges/".length, -"/status".length);
          const found = edges.find((e) => e.id === id);
          if (!found) return reply(404, { error: { code: "not_found", message: "no such edge" } });
          return { edge: id, name: found.name, online: true, last_seen: T0, conditions: [], requests: [], events: [] };
        },
      },
      {
        method: "GET",
        path: /^\/edges\/([^/]+)\/resolved$/,
        refuses: true,
        body: (c: Call) => {
          const id = c.path.slice("/edges/".length, -"/resolved".length);
          const found = edges.find((e) => e.id === id);
          if (!found) return reply(404, { error: { code: "not_found", message: "no such edge" } });
          return {
            stored: { id, name: found.name, key: FP_A },
            effective: { id, name: found.name, key: FP_A, auto_update: true, firewall: { ack_wait_ms: 20 } },
            inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
            revision: "rev-1",
          };
        },
      },
      {
        method: "GET",
        path: "/unifi/controllers",
        refuses: true,
        body: () =>
          controllersFail
            ? reply(500, { error: { code: "internal", message: "Controllers unavailable" } })
            : controllers,
      },
      { method: "GET", path: "/unifi/status", pure: true, body: { edges: [] } },
      { method: "GET", path: "/unifi/network-policies", pure: true, body: [] },
      { method: "GET", path: "/unifi/writes", pure: true, body: [] },
      {
        method: "GET",
        path: "/secrets",
        refuses: true,
        body: () =>
          secretsFail
            ? reply(500, { error: { code: "internal", message: "Secrets unavailable" } })
            : { items: [{ name: "unifi-key" }] },
      },
      {
        method: "GET",
        path: "/trust-stores",
        refuses: true,
        body: () =>
          storesFail
            ? reply(500, { error: { code: "internal", message: "Trust stores unavailable" } })
            : { items: [{ id: "ca-1", name: "Private CA" }], next_cursor: null },
      },
    ];

    // 1. Direct link to unknown gateway shows Gateway not found and suppresses settings/controller/delete.
    devicesFail = false;
    mockApi([
      { method: "GET", path: "/unifi/known-devices", body: [] },
      ...routes,
    ]);
    const missingView = renderLive("/unifi-devices/ghost-edge/settings");
    const missingInspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(missingInspector).findByText(/is not registered on Core/i)).toBeInTheDocument();
    expect(within(missingInspector).queryByLabelText("Gateway name")).not.toBeInTheDocument();
    expect(within(missingInspector).queryByLabelText("Console URL")).not.toBeInTheDocument();
    expect(within(missingInspector).queryByRole("button", { name: "Delete gateway" })).not.toBeInTheDocument();
    // The list still shows a failed read of pending keys without hiding Home gateway.
    expect(screen.getByText("Home gateway")).toBeInTheDocument();
    expect(screen.getByText("Could not load pending gateway keys")).toBeInTheDocument();
    missingView.unmount();
    devicesFail = true;

    // 2. Existing gateway with unavailable controllers shows error (not blank create form) while gateway settings work.
    mockApi(routes);
    const e1View = renderLive("/unifi-devices/e1/settings");
    expect(await screen.findByText("Could not load UniFi devices")).toBeInTheDocument();
    const { qc } = e1View;
    const gwName = await screen.findByLabelText("Gateway name");
    expect(gwName).toHaveValue("Home gateway");
    expect(await screen.findByText("Could not load UniFi controller")).toBeInTheDocument();
    expect(screen.queryByLabelText("Console URL")).not.toBeInTheDocument();

    // Keep unrelated unsaved gateway name draft intact while retrying controller read.
    fireEvent.change(gwName, { target: { value: "Draft kept" } });
    controllersFail = false;
    controllers = [];
    const inspector = screen.getByRole("complementary", { name: "Details" });
    const initialCtlSection = within(inspector)
      .getByRole("heading", { name: "UniFi controller" })
      .closest("section") as HTMLElement;
    fireEvent.click(within(initialCtlSection).getByRole("button", { name: "Retry" }));
    // Only after confirming absence does the blank controller form appear; secret/store failures stay recoverable beside pickers.
    expect(await within(inspector).findByLabelText("Console URL")).toHaveValue("");
    const ctlSection = within(inspector)
      .getByRole("heading", { name: "UniFi controller" })
      .closest("section") as HTMLElement;
    expect(await within(ctlSection).findByText("Could not load secrets")).toBeInTheDocument();
    fireEvent.click(within(ctlSection).getByRole("button", { name: "CA" }));
    expect(await within(ctlSection).findByText("Could not load trust stores")).toBeInTheDocument();
    expect(gwName).toHaveValue("Draft kept");

    // Retrying secrets and trust stores recovers pickers without losing unrelated drafts.
    secretsFail = false;
    storesFail = false;
    pendingFail = false;
    devicesFail = false;
    fireEvent.click(within(ctlSection).getAllByRole("button", { name: "Retry" })[0]!);
    fireEvent.click(within(ctlSection).getAllByRole("button", { name: "Retry" })[1]!);
    await waitFor(() => expect(within(ctlSection).queryByText("Could not load secrets")).not.toBeInTheDocument());
    await waitFor(() => expect(within(ctlSection).queryByText("Could not load trust stores")).not.toBeInTheDocument());
    expect(gwName).toHaveValue("Draft kept");

    // 3. Deleting the gateway in another session transitions the open inspector to Gateway not found.
    edges = [];
    await qc.invalidateQueries({ queryKey: ["edges"] });
    expect(await within(inspector).findByText(/is not registered on Core/i)).toBeInTheDocument();
    expect(within(inspector).queryByRole("button", { name: "Delete gateway" })).not.toBeInTheDocument();
    e1View.unmount();

    // 4. Opening a newly registered gateway whose /edges list is momentarily stale refetches instead of falsely showing Gateway not found.
    let staleEdgeReads = 0;
    const newEdgeRecord = {
      id: "e-fresh",
      name: "Newly added gateway",
      key: FP_A,
      status: { edge: "e-fresh", online: true, last_seen: T0, conditions: [] },
    };
    mockApi([
      {
        method: "GET",
        path: "/edges",
        body: () => {
          staleEdgeReads += 1;
          return { items: staleEdgeReads === 1 ? [] : [newEdgeRecord], next_cursor: null };
        },
      },
      { method: "GET", path: "/edges/pending", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/devices", pure: true, body: [] },
      {
        method: "GET",
        path: "/edges/e-fresh/status",
        pure: true,
        body: { edge: "e-fresh", name: "Newly added gateway", online: true, last_seen: T0, conditions: [], requests: [], events: [] },
      },
      {
        method: "GET",
        path: "/edges/e-fresh/resolved",
        pure: true,
        body: {
          stored: { id: "e-fresh", name: "Newly added gateway", key: FP_A },
          effective: { id: "e-fresh", name: "Newly added gateway", key: FP_A, auto_update: true, firewall: { ack_wait_ms: 20 } },
          inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
          revision: "rev-fresh",
        },
      },
      { method: "GET", path: "/unifi/controllers", pure: true, body: [] },
      { method: "GET", path: "/unifi/status", pure: true, body: { edges: [] } },
      { method: "GET", path: "/unifi/network-policies", pure: true, body: [] },
      { method: "GET", path: "/unifi/writes", pure: true, body: [] },
    ]);
    const freshView = renderLive("/unifi-devices/e-fresh/settings");
    const freshGwName = await screen.findByLabelText("Gateway name");
    expect(freshGwName).toHaveValue("Newly added gateway");
    expect(staleEdgeReads).toBeGreaterThanOrEqual(2);
    freshView.unmount();
  });
});

describe("a pending key that is answered while lists are read slowly (#2900)", () => {
  /** Two pending keys; `read` holds back later reads of the gateway list, reads of the keys after an answer, and those of UniFi's devices. */
  function pendingRoutes(read: {
    edges?: () => Promise<unknown>;
    pending?: () => Promise<unknown>;
    devices?: () => Promise<unknown>;
  }) {
    const item = (key: string, key_path: string): PendingEdge => ({
      key,
      key_path,
      addr: "198.51.100.21:41234",
      claimed_name: "Lab gateway",
      first_seen: T0,
      last_seen: T1,
    });
    let pending = [item(FP_PEND_1_DISPLAY, FP_PEND_1_PATH), item(FP_PEND_2_DISPLAY, FP_PEND_2_PATH)];
    let edges: Record<string, unknown>[] = [];
    let answered = false;
    let listReads = 0;
    let statusReads = 0;
    const answer = (path: string) => {
      answered = true;
      pending = pending.filter((p) => p.key_path !== path);
    };
    const lab = { id: "e-lab", name: "Lab gateway", key: FP_PEND_1_DISPLAY };
    const addLab = () => {
      edges = [{ ...lab, status: { edge: "e-lab", online: false, last_seen: null, conditions: [] } }];
    };
    const api = mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/settings", pure: true, body: () => baseSettings() },
      ...(read.devices ? [{ method: "GET", path: "/unifi/known-devices", body: read.devices }] : []),
      {
        method: "GET",
        path: "/edges",
        body: async () => {
          if (++listReads > 1) await read.edges?.();
          return { items: edges, next_cursor: null };
        },
      },
      {
        method: "GET",
        path: "/edges/pending",
        body: async () => {
          if (answered) await read.pending?.();
          return { items: pending, next_cursor: null };
        },
      },
      {
        method: "POST",
        path: `/edges/pending/${FP_PEND_1_PATH}/approve`,
        body: () => {
          answer(FP_PEND_1_PATH);
          addLab();
          return reply(201, { id: "e-lab", warnings: [] });
        },
      },
      {
        method: "DELETE",
        path: `/edges/pending/${FP_PEND_2_PATH}`,
        body: () => {
          answer(FP_PEND_2_PATH);
          return reply(204, null);
        },
      },
      {
        method: "GET",
        path: "/edges/e-lab/status",
        body: () => {
          // Ends a loop of reads, so that a test sees it instead of hanging.
          if (++statusReads > 5) return new Promise(() => {});
          return { edge: "e-lab", name: "Lab gateway", online: false, last_seen: null, hello: null, conditions: [], requests: [], events: [] };
        },
      },
      {
        method: "GET",
        path: "/edges/e-lab/resolved",
        pure: true,
        body: { stored: lab, effective: lab, inherited: {}, revision: "rev-1" },
      },
    ]);
    return { ...api, lab: addLab };
  }

  async function press(fingerprint: string, button: string) {
    const card = (await screen.findByText(fingerprint)).closest(".live-card") as HTMLElement;
    fireEvent.click(within(card).getByRole("button", { name: button }));
  }

  it("says that a gateway is approved, and opens it, before the gateway list is read again", async () => {
    const never = () => new Promise(() => {});
    // The new gateway isn't taken for another device, which would be looked up there.
    pendingRoutes({ edges: never, devices: never });
    renderLive("/unifi-devices/new");
    await press(FP_PEND_1_DISPLAY, "Approve gateway");
    expect(await screen.findByText("Gateway approved")).toBeInTheDocument();
    await waitFor(() => expect(window.location.pathname).toBe("/unifi-devices/e-lab"));
    const details = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(details).findByText("Never connected")).toBeInTheDocument();
    expect(screen.queryByText("Gateway not found")).not.toBeInTheDocument();
  });

  it("removes the card of a dismissed key with the message, before the keys are read again", async () => {
    const api = pendingRoutes({ pending: () => new Promise(() => {}) });
    renderLive("/unifi-devices/new");
    await press(FP_PEND_2_DISPLAY, "Dismiss");
    expect(await screen.findByText("Pending key dismissed")).toBeInTheDocument();
    expect(screen.queryByText(FP_PEND_2_DISPLAY)).not.toBeInTheDocument();
    expect(screen.getByText(FP_PEND_1_DISPLAY)).toBeInTheDocument();
    const reads = api.calls.filter((c) => c.method === "GET" && c.path === "/edges/pending");
    expect(reads.length).toBeGreaterThan(1);
  });

  it("lets a slow read of the gateway list finish when the open gateway isn't in the old list", async () => {
    let finish!: () => void;
    const slow = new Promise<void>((resolve) => {
      finish = resolve;
    });
    const api = pendingRoutes({ edges: () => slow });
    // As one that was added in another session a moment ago.
    renderLive("/unifi-devices/e-lab");
    expect(await screen.findByText("Never connected")).toBeInTheDocument();
    const reads = (path: string) => api.calls.filter((c) => c.method === "GET" && c.path === path).length;
    // The status and settings are here. Give a loop of reads the time to show.
    // flaky-ok: proves that no further read comes; too short can only pass
    await act(() => new Promise((resolve) => setTimeout(resolve, 100)));
    // The first, and one more because the gateway wasn't there.
    expect({ list: reads("/edges"), status: reads("/edges/e-lab/status") }).toEqual({ list: 2, status: 2 });
    api.lab();
    finish();
    // The name can be edited once the list has the gateway.
    expect(await screen.findByRole("button", { name: /rename/i })).toBeInTheDocument();
  });
});
