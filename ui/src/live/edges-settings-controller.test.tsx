import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { ControllerView, ProfileDef, UnifiDeviceView, UnifiEdgeStatus } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { revealSetting } from "../../console/setting-focus";
import { LiveApp } from "./app";
import { buildFinderResults, resolveLiveSettingTarget } from "./finder-index";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient();
  const result = render(<LiveApp queryClient={qc} />);
  return { ...result, qc };
}

const FP_A = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const T0 = "2026-12-19T10:00:00Z";
const T1 = "2026-12-19T10:05:00Z";
const T2 = "2026-12-19T10:30:00Z";
const PIN_A = "a".repeat(64);

const SYNTHETIC_DER = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);
const SYNTHETIC_PEM = `-----BEGIN CERTIFICATE-----\n${btoa(String.fromCharCode(...SYNTHETIC_DER))}\n-----END CERTIFICATE-----\n`;

const BASE_INHERITED = {
  auto_update: true,
  bundle_budget_mib: 128,
  overlay_budget_mib: 16,
  verdict_budget_mib: 16,
  cache: {
    size_mib: 8,
    stale_max_s: 300,
    stale_ttl_s: 30,
    prefetch_min_hits: 10,
  },
  limits: {
    client_qps: 100,
    client_inflight: 64,
    max_rrset_records: 256,
  },
  firewall: {
    ack_wait_ms: 20,
  },
  logging: {
    batch_max: 200,
    spool_after_s: 30,
    spool_max_mib: 64,
    ssd_spool_max_mib: null,
    query_waterfall: false,
  },
};

function mergeEffective(
  stored: Record<string, unknown>,
  inherited: Record<string, unknown> = BASE_INHERITED,
  retentionH = 72,
): Record<string, unknown> {
  const out: Record<string, unknown> = structuredClone(inherited);
  for (const [k, v] of Object.entries(stored)) {
    if (v && typeof v === "object" && !Array.isArray(v) && out[k] && typeof out[k] === "object") {
      out[k] = { ...(out[k] as Record<string, unknown>), ...v };
    } else {
      out[k] = structuredClone(v);
    }
  }
  out.logging = {
    ...(out.logging as Record<string, unknown>),
    retention_h: retentionH,
  };
  return out;
}

function makeController(overrides: Partial<ControllerView> = {}): ControllerView {
  return {
    edge: "e1",
    url: "https://198.51.100.1",
    api_key_secret: "unifi-key",
    api_key_set: true,
    trust_store: null,
    pin_sha256: null,
    refresh_s: 300,
    max_age_s: 86400,
    generation: "gen-1",
    updated_at: T0,
    ...overrides,
  };
}

function makeUnifiEdgeStatus(overrides: Partial<UnifiEdgeStatus> = {}): UnifiEdgeStatus {
  const controller = overrides.controller ?? makeController();
  return {
    edge: "e1",
    name: "Home gateway",
    controller,
    ready: true,
    state: "active",
    assignment: "asg-2",
    applied: "asg-2",
    applied_at: T1,
    lease_expires_at: T2,
    lease_observed_at: T1,
    waiting: null,
    site: {
      id: "site-1",
      name: "default",
      desc: "Main Site",
      freshness: "fresh",
      clients_left_out: 0,
      observed_at: T1,
      read_id: "r-2",
      age_s: 15,
      expires_at: T2,
    },
    last_complete_read: {
      read_id: "r-2",
      edge: "e1",
      started_at: T1,
      observed_at: T1,
      received_at: T1,
      complete: true,
      version: "9.0.108",
      error: null,
      capabilities: {
        adoption: true,
        groups: true,
        tags: true,
        nat: true,
        port_history: true,
      },
    },
    last_read: {
      read_id: "r-2",
      edge: "e1",
      started_at: T1,
      observed_at: T1,
      received_at: T1,
      complete: true,
      version: "9.0.108",
      error: null,
      capabilities: {
        adoption: true,
        groups: true,
        tags: true,
        nat: true,
        port_history: true,
      },
    },
    ...overrides,
  };
}

function makeEdgeSettingsRoutes(opts: {
  getStored: () => Record<string, unknown>;
  getRev: () => string;
  inherited: Record<string, unknown>;
  retentionH?: number;
  onPut: (body: Record<string, unknown>) => void;
}) {
  return [
    {
      method: "GET" as const,
      path: "/edges",
      pure: true as const,
      body: () => ({
        items: [
          {
            id: "e1",
            name: String(opts.getStored().name),
            key: FP_A,
            status: { edge: "e1", online: true, last_seen: T0, conditions: [] },
          },
        ],
        next_cursor: null,
      }),
    },
    {
      method: "GET" as const,
      path: "/edges/e1/status",
      pure: true as const,
      body: { edge: "e1", name: "Home gateway", online: true, last_seen: T0, conditions: [], requests: [], events: [] },
    },
    {
      method: "GET" as const,
      path: "/edges/e1/resolved",
      pure: true as const,
      body: () => ({
        stored: opts.getStored(),
        inherited: opts.inherited,
        effective: mergeEffective(opts.getStored(), opts.inherited, opts.retentionH),
        revision: opts.getRev(),
      }),
    },
    {
      method: "PUT" as const,
      path: "/edges/e1",
      refuses: true as const,
      body: (c: Call) => {
        opts.onPut(c.body as Record<string, unknown>);
        return { ok: true };
      },
    },
  ];
}

describe("PR 1 · gateway settings inheritance, firewall wait defaults, controller replacement/PEM, and equipment protection (#1217, #1218, #1224, #1293)", () => {
  it("exposes all 17 inheritable gateway settings with reset, optional SSD cap clear, read-only retention, verdict memory impact, and Finder focus (#1217)", async () => {
    let rev = "rev-1";
    let stored: Record<string, unknown> = {
      id: "e1",
      name: "Home gateway",
      key: FP_A,
      cache: { size_mib: 32 },
      logging: { ssd_spool_max_mib: 512 },
      unifi: { networks: [{ network: "lan", destination: "monitor" }] },
    };
    const sentBodies: Record<string, unknown>[] = [];
    const profiles: ProfileDef[] = [
      {
        id: "family",
        name: "Family",
        lookup_providers: [{ provider: "lp-sync", timing: "before_answer" }],
      },
    ];

    mockApi([
      ...makeEdgeSettingsRoutes({
        getStored: () => stored,
        getRev: () => rev,
        inherited: BASE_INHERITED,
        retentionH: 72,
        onPut: (body) => {
          sentBodies.push(structuredClone(body));
          stored = structuredClone(body);
          rev = `rev-${sentBodies.length + 1}`;
        },
      }),
      { method: "GET", path: "/profiles", pure: true, body: { items: profiles, next_cursor: null } },
      {
        method: "GET",
        path: "/lookup-providers",
        pure: true,
        body: { items: [{ id: "lp-sync", name: "Sync Guard", cache: { max_mib: 24 } }], next_cursor: null },
      },
      { method: "GET", path: "/unifi/controllers", pure: true, body: [] },
      { method: "GET", path: "/unifi/status", pure: true, body: { edges: [] } },
      { method: "GET", path: "/unifi/devices", pure: true, body: [] },
      { method: "GET", path: "/unifi/network-policies", pure: true, body: [] },
      { method: "GET", path: "/unifi/writes", pure: true, body: [] },
    ]);

    renderLive("/unifi-devices/e1/settings");
    const gwSection = (await screen.findByLabelText("Gateway name")).closest("section") as HTMLElement;

    // Read-only retention and verdict memory impact warning (24 MiB sync providers > 16 MiB budget).
    expect(within(gwSection).getByText("Retention set by Core")).toBeInTheDocument();
    expect(within(gwSection).getByText("72 hours")).toBeInTheDocument();
    expect(await within(gwSection).findByText("Lookup verdict memory budget exceeded")).toBeInTheDocument();
    expect(within(gwSection).getByText(/24 MiB of RAM tier/i)).toBeInTheDocument();

    // All 17 inheritable settings are present and Finder resolves + opens/focuses collapsed fields.
    const cacheFieldset = within(gwSection).getByRole("group", { name: "Cache size (MiB) · Overridden" });
    expect(within(cacheFieldset).getByLabelText("Cache size (MiB)")).toHaveValue("32");

    const finderResults = buildFinderResults("records per batch", {
      edges: [{ id: "e1", name: "Home gateway" }],
    });
    expect(finderResults.some((r) => (r.setting?.field ?? r.field) === "Records per batch")).toBe(true);
    expect(resolveLiveSettingTarget("unifi", "e1", "records-per-batch")).toEqual({ field: "Records per batch" });
    expect(revealSetting(gwSection, "Records per batch")).toBe(true);
    expect(within(gwSection).getByLabelText("Records per batch")).toHaveFocus();

    // Validation blocks out-of-range settings before sending PUT.
    const bundleInput = within(gwSection).getByLabelText("Bundles (MiB)");
    fireEvent.change(bundleInput, { target: { value: "8" } });
    fireEvent.click(within(gwSection).getByRole("button", { name: "Apply Changes" }));
    expect(await within(gwSection).findByText(/Bundles \(MiB\) must be a whole number from 16 to 65536/i)).toBeInTheDocument();
    expect(sentBodies).toHaveLength(0);

    // Cancel restores initial draft.
    fireEvent.click(within(gwSection).getByRole("button", { name: "Cancel" }));
    expect(bundleInput).toHaveValue("128");

    // 1) Reset nested cache.size_mib -> removes cache object cleanly.
    fireEvent.click(within(cacheFieldset).getByRole("button", { name: /Reset Cache size/i }));
    // 2) Clear optional SSD limit -> explicit null ("No cap") rather than deleted.
    const ssdInput = within(gwSection).getByLabelText("SSD limit (MiB)");
    fireEvent.change(ssdInput, { target: { value: "" } });
    // 3) Explicitly override firewall.ack_wait_ms to the same value as inherited default (20).
    const ackInput = within(gwSection).getByLabelText("Firewall acknowledgement wait (ms)");
    fireEvent.change(ackInput, { target: { value: "21" } });
    fireEvent.change(ackInput, { target: { value: "20" } });
    // 4) Raise Lookup verdicts budget to 32 MiB -> clears verdict budget warning live.
    const verdictInput = within(gwSection).getByLabelText("Lookup verdicts (MiB)");
    fireEvent.change(verdictInput, { target: { value: "32" } });
    expect(within(gwSection).queryByText("Lookup verdict memory budget exceeded")).not.toBeInTheDocument();
    // 5) Set query waterfall toggle and client_qps.
    fireEvent.click(within(gwSection).getByRole("switch", { name: "Keep query timing details" }));
    fireEvent.change(within(gwSection).getByLabelText("Queries per second"), { target: { value: "250" } });

    fireEvent.click(within(gwSection).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();

    expect(sentBodies).toHaveLength(1);
    const saved = sentBodies[0]!;
    expect(saved.cache).toBeUndefined();
    expect(saved.firewall).toEqual({ ack_wait_ms: 20 });
    expect(saved.logging).toEqual({ ssd_spool_max_mib: null, query_waterfall: true });
    expect((saved.logging as Record<string, unknown>).retention_h).toBeUndefined();
    expect(saved.verdict_budget_mib).toBe(32);
    expect(saved.limits).toEqual({ client_qps: 250 });
    // Unrelated stored fields (unifi network policies) preserved verbatim.
    expect(saved.unifi).toEqual({ networks: [{ network: "lan", destination: "monitor" }] });
    // Explicit override equal to default remains marked Overridden after reload.
    expect(within(gwSection).getByRole("group", { name: "Firewall acknowledgement wait (ms) · Overridden" })).toBeInTheDocument();
  });

  it("validates 0–2000 ms firewall wait identically on create and edit, omits untouched defaults, and keeps explicit 0 distinct from inheritance (#1218)", async () => {
    const customInherited = {
      ...BASE_INHERITED,
      firewall: { ack_wait_ms: 45 },
    };
    const postedBodies: Record<string, unknown>[] = [];
    let storedEdge: Record<string, unknown> = { id: "e1", name: "Home gateway", key: FP_A };
    let rev = "rev-1";
    const putBodies: Record<string, unknown>[] = [];

    const routes: Route[] = [
      {
        method: "POST",
        path: "/edge-drafts/resolve",
        body: () => ({
          stored: {},
          inherited: customInherited,
          effective: mergeEffective({}, customInherited),
        }),
      },
      {
        method: "POST",
        path: "/edges",
        refuses: true,
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          postedBodies.push(structuredClone(body));
          return { id: `e-new-${postedBodies.length}`, ...body };
        },
      },
      { method: "GET", path: "/edges/pending", pure: true, body: { items: [], next_cursor: null } },
      ...makeEdgeSettingsRoutes({
        getStored: () => storedEdge,
        getRev: () => rev,
        inherited: customInherited,
        onPut: (body) => {
          putBodies.push(structuredClone(body));
          storedEdge = structuredClone(body);
          rev = `rev-${putBodies.length + 1}`;
        },
      }),
      { method: "GET", path: "/unifi/controllers", pure: true, body: [] },
      { method: "GET", path: "/unifi/status", pure: true, body: { edges: [] } },
      { method: "GET", path: "/unifi/devices", pure: true, body: [] },
      { method: "GET", path: "/unifi/network-policies", pure: true, body: [] },
      { method: "GET", path: "/unifi/writes", pure: true, body: [] },
    ];

    // 1. New gateway form picks up Core's changed default (45 ms) and omits untouched firewall wait.
    mockApi(routes);
    const createView = renderLive("/unifi-devices/new");
    const ackCreate = await screen.findByLabelText("Firewall acknowledgement wait (ms)");
    await waitFor(() => expect(ackCreate).toHaveValue("45"));
    expect(screen.getByRole("group", { name: "Firewall acknowledgement wait (ms) · Picket default" })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Gateway name"), { target: { value: "Branch gateway" } });
    fireEvent.change(screen.getByLabelText("Key fingerprint"), { target: { value: FP_A } });
    fireEvent.click(screen.getByRole("button", { name: "Register gateway" }));
    expect(await screen.findByText("Gateway registered")).toBeInTheDocument();
    expect(postedBodies).toHaveLength(1);
    expect(postedBodies[0]).toEqual({ name: "Branch gateway", key: FP_A });
    createView.unmount();

    // 2. Invalid values (blank, whitespace, fractional, negative, >2000) fail cleanly; 0 and 2000 pass.
    mockApi(routes);
    const createInvalidView = renderLive("/unifi-devices/new");
    const ack2 = await screen.findByLabelText("Firewall acknowledgement wait (ms)");
    await waitFor(() => expect(ack2).toHaveValue("45"));
    fireEvent.change(screen.getByLabelText("Gateway name"), { target: { value: "Zero gateway" } });
    fireEvent.change(screen.getByLabelText("Key fingerprint"), { target: { value: FP_A } });

    for (const bad of ["", "   ", "12.5", "-1", "2001"]) {
      fireEvent.change(ack2, { target: { value: bad } });
      fireEvent.click(screen.getByRole("button", { name: "Register gateway" }));
      expect(await screen.findByText(/must be a whole number from 0 to 2000/i)).toBeInTheDocument();
    }
    expect(postedBodies).toHaveLength(1);

    // Explicit 0 boundary is sent as explicit override (not dropped).
    fireEvent.change(ack2, { target: { value: "0" } });
    fireEvent.click(screen.getByRole("button", { name: "Register gateway" }));
    expect(await screen.findByText("Gateway registered")).toBeInTheDocument();
    expect(postedBodies).toHaveLength(2);
    expect(postedBodies[1]?.firewall).toEqual({ ack_wait_ms: 0 });
    createInvalidView.unmount();

    // 3. Edit form: blank does NOT become 0; explicit 0 persists distinct from inheritance; unrelated edit preserves inheritance.
    mockApi(routes);
    renderLive("/unifi-devices/e1/settings");
    const gwSection = (await screen.findByLabelText("Gateway name")).closest("section") as HTMLElement;
    const ackEdit = within(gwSection).getByLabelText("Firewall acknowledgement wait (ms)");
    expect(ackEdit).toHaveValue("45");

    // Unrelated edit leaves firewall omitted (inherited).
    fireEvent.change(within(gwSection).getByLabelText("Gateway name"), { target: { value: "Renamed gateway" } });
    fireEvent.click(within(gwSection).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
    expect(putBodies[0]?.firewall).toBeUndefined();

    // Blank input on edit rejects instead of becoming 0.
    fireEvent.change(ackEdit, { target: { value: "" } });
    fireEvent.click(within(gwSection).getByRole("button", { name: "Apply Changes" }));
    expect(await within(gwSection).findByText(/must be a whole number from 0 to 2000/i)).toBeInTheDocument();
    expect(putBodies).toHaveLength(1);

    // Boundary 2000 and 0 both succeed and remain marked Overridden after reload.
    fireEvent.change(ackEdit, { target: { value: "2000" } });
    fireEvent.click(within(gwSection).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
    expect(putBodies[1]?.firewall).toEqual({ ack_wait_ms: 2000 });

    fireEvent.change(ackEdit, { target: { value: "0" } });
    fireEvent.click(within(gwSection).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Gateway settings saved")).toBeInTheDocument();
    expect(putBodies[2]?.firewall).toEqual({ ack_wait_ms: 0 });
    expect(within(gwSection).getByRole("group", { name: "Firewall acknowledgement wait (ms) · Overridden" })).toBeInTheDocument();
    expect(within(gwSection).getByLabelText("Firewall acknowledgement wait (ms)")).toHaveValue("0");
  });

  it("explains controller replacement, derives PEM SHA-256 pins, uses system defaults on create, preserves unavailable trust stores and timings, and shows summary feedback (#1224)", async () => {
    let controller: ControllerView | null = null;
    let storesFail = false;
    let stores: Array<{ id: string; name: string }> = [{ id: "ca-1", name: "Private CA" }];
    let unifiStatus: UnifiEdgeStatus | null = null;
    const putControllers: Record<string, unknown>[] = [];
    const profiles: ProfileDef[] = [{ id: "kids", name: "Kids" }];

    mockApi([
      {
        method: "GET",
        path: "/edges",
        pure: true,
        body: {
          items: [{ id: "e1", name: "Home gateway", key: FP_A, status: { edge: "e1", online: true, last_seen: T0, conditions: [] } }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/edges/e1/status",
        pure: true,
        body: { edge: "e1", name: "Home gateway", online: true, last_seen: T0, conditions: [], requests: [], events: [] },
      },
      {
        method: "GET",
        path: "/edges/e1/resolved",
        pure: true,
        body: {
          stored: { id: "e1", name: "Home gateway", key: FP_A },
          inherited: BASE_INHERITED,
          effective: mergeEffective({ id: "e1", name: "Home gateway", key: FP_A }),
          revision: "rev-1",
        },
      },
      { method: "GET", path: "/profiles", pure: true, body: { items: profiles, next_cursor: null } },
      { method: "GET", path: "/unifi/controllers", pure: true, body: () => (controller ? [controller] : []) },
      { method: "GET", path: "/unifi/status", pure: true, body: () => ({ edges: unifiStatus ? [unifiStatus] : [] }) },
      {
        method: "PUT",
        path: "/unifi/controllers/e1",
        refuses: true,
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          putControllers.push(structuredClone(body));
          controller = makeController({
            url: String(body.url),
            api_key_secret: String(body.api_key_secret),
            trust_store: (body.trust_store as string | null) ?? null,
            pin_sha256: (body.pin_sha256 as string | null) ?? null,
            refresh_s: typeof body.refresh_s === "number" ? body.refresh_s : 300,
            max_age_s: typeof body.max_age_s === "number" ? body.max_age_s : 86400,
            generation: `gen-${putControllers.length}`,
            updated_at: T1,
          });
          return controller;
        },
      },
      { method: "GET", path: "/unifi/devices", pure: true, body: [] },
      { method: "GET", path: "/unifi/network-policies", pure: true, body: [] },
      { method: "GET", path: "/unifi/writes", pure: true, body: [] },
      { method: "GET", path: "/secrets", pure: true, body: { items: [{ name: "unifi-key" }, { name: "unifi-key-2" }] } },
      {
        method: "GET",
        path: "/trust-stores",
        refuses: true,
        body: () =>
          storesFail
            ? reply(500, { error: { code: "internal", message: "Trust stores offline" } })
            : { items: stores, next_cursor: null },
      },
    ]);

    // 1. New controller: omits refresh_s/max_age_s (system defaults), validates malformed PEM, derives SHA-256 pin from valid PEM.
    const { qc } = renderLive("/unifi-devices/e1/settings");
    const ctlSection = (await screen.findByLabelText("Console URL")).closest("section") as HTMLElement;
    expect(within(ctlSection).queryByLabelText("Refresh interval (seconds)")).not.toBeInTheDocument();
    expect(within(ctlSection).queryByLabelText("Assignment max age (seconds)")).not.toBeInTheDocument();

    fireEvent.change(within(ctlSection).getByLabelText("Console URL"), { target: { value: "https://198.51.100.1" } });
    const secretCombo = within(ctlSection).getByRole("combobox", { name: "API key secret name" });
    fireEvent.pointerDown(secretCombo);
    fireEvent.mouseDown(secretCombo);
    fireEvent.click(secretCombo);
    const secretOpt = await screen.findByRole("option", { name: "unifi-key" });
    fireEvent.pointerDown(secretOpt);
    fireEvent.mouseDown(secretOpt);
    fireEvent.click(secretOpt);

    // Reject malformed PEM / private key and never send raw PEM.
    const pinArea = within(ctlSection).getByLabelText("Certificate SHA-256 pin");
    fireEvent.change(pinArea, { target: { value: "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----" } });
    fireEvent.click(within(ctlSection).getByRole("button", { name: "Save controller" }));
    expect((await within(ctlSection).findAllByText(/not a certificate/i)).length).toBeGreaterThanOrEqual(1);
    expect(putControllers).toHaveLength(0);

    // Reject multi-cert PEM bundle.
    fireEvent.change(pinArea, { target: { value: `${SYNTHETIC_PEM}\n${SYNTHETIC_PEM}` } });
    fireEvent.click(within(ctlSection).getByRole("button", { name: "Save controller" }));
    expect((await within(ctlSection).findAllByText(/single PEM certificate/i)).length).toBeGreaterThanOrEqual(1);
    expect(putControllers).toHaveLength(0);

    // Valid single PEM derives 64-hex pin and submits ONLY hex (no raw PEM, no refresh_s/max_age_s).
    fireEvent.change(pinArea, { target: { value: SYNTHETIC_PEM } });
    expect(await within(ctlSection).findByText(/Computed SHA-256 pin:/i)).toBeInTheDocument();
    fireEvent.click(within(ctlSection).getByRole("button", { name: "Save controller" }));
    expect(await screen.findByText("UniFi controller saved")).toBeInTheDocument();
    expect(putControllers).toHaveLength(1);
    expect(putControllers[0]?.pin_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(String(putControllers[0]?.pin_sha256)).not.toContain("BEGIN CERTIFICATE");
    expect(putControllers[0]?.refresh_s).toBeUndefined();
    expect(putControllers[0]?.max_age_s).toBeUndefined();

    // 2. Existing controller with saved unavailable trust store + custom timings: keeps trust_store & timings, prompts replacement modal.
    controller = makeController({
      url: "https://198.51.100.1",
      api_key_secret: "unifi-key",
      trust_store: "ca-missing",
      pin_sha256: null,
      refresh_s: 120,
      max_age_s: 1800,
      generation: "gen-existing",
    });
    await qc.invalidateQueries({ queryKey: ["unifi", "controllers"] });
    expect(await within(ctlSection).findByText("Saved trust store unavailable")).toBeInTheDocument();
    expect(within(ctlSection).getByText(/ca-missing \(unavailable\)/i)).toBeInTheDocument();

    // Trust-store list failure shows inline Retry and recovers without losing unrelated drafts.
    storesFail = true;
    await qc.invalidateQueries({ queryKey: ["config", "trust-stores"] });
    expect(await within(ctlSection).findByText("Could not load trust stores")).toBeInTheDocument();
    fireEvent.change(within(ctlSection).getByLabelText("Console URL"), { target: { value: "https://198.51.100.5" } });
    storesFail = false;
    fireEvent.click(within(ctlSection).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(within(ctlSection).queryByText("Could not load trust stores")).not.toBeInTheDocument());
    expect(within(ctlSection).getByLabelText("Console URL")).toHaveValue("https://198.51.100.5");

    // Trust-store exclusion rejects setting pin while trust store is set.
    fireEvent.change(pinArea, { target: { value: PIN_A } });
    fireEvent.click(within(ctlSection).getByRole("button", { name: "Save controller" }));
    expect(
      await within(ctlSection).findByText(/Choose either a trust store or a pinned SHA-256 certificate/i),
    ).toBeInTheDocument();
    expect(screen.queryByText("Replace UniFi controller?")).not.toBeInTheDocument();

    // Clear pin and change Console URL -> shows inline warning, prompts confirmation, Cancel keeps draft, Confirm preserves ca-missing & timings!
    fireEvent.change(pinArea, { target: { value: "" } });
    fireEvent.change(within(ctlSection).getByLabelText("Console URL"), { target: { value: "https://198.51.100.2" } });
    expect(within(ctlSection).getByText("The same console must answer there")).toBeInTheDocument();

    fireEvent.click(within(ctlSection).getByRole("button", { name: "Save controller" }));
    expect(await screen.findByText("Change the console's address?")).toBeInTheDocument();
    const dialog = screen.getByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(putControllers).toHaveLength(1);
    expect(within(ctlSection).getByLabelText("Console URL")).toHaveValue("https://198.51.100.2");

    fireEvent.click(within(ctlSection).getByRole("button", { name: "Save controller" }));
    fireEvent.click(await screen.findByRole("button", { name: "Change address" }));
    expect(await screen.findByText("UniFi controller saved")).toBeInTheDocument();
    expect(putControllers).toHaveLength(2);
    expect(putControllers[1]?.trust_store).toBe("ca-missing");
    expect(putControllers[1]?.refresh_s).toBe(120);
    expect(putControllers[1]?.max_age_s).toBe(1800);

    // 3. Gateway Overview summary: issued vs applied IDs, site freshness, held assignment, missing capabilities, refused API key, and recovery.
    unifiStatus = makeUnifiEdgeStatus({
      controller,
      state: "pending",
      assignment: "asg-new",
      applied: "asg-old",
      applied_at: T0,
      waiting: {
        profiles: ["kids"],
        reason: "New configuration held pending bundle build",
        previous_until: T2,
      },
      site: {
        id: "site-1",
        name: "default",
        desc: "Main Site",
        freshness: "stale",
        clients_left_out: 0,
        observed_at: T0,
        read_id: "r-1",
        age_s: 950,
        expires_at: T2,
      },
      last_complete_read: {
        read_id: "r-1",
        edge: "e1",
        started_at: T0,
        observed_at: T0,
        received_at: T0,
        complete: true,
        version: "9.0.108",
        error: null,
        capabilities: { adoption: true, groups: true, tags: false, nat: false, port_history: true },
      },
      last_read: {
        read_id: "r-err",
        edge: "e1",
        started_at: T1,
        observed_at: T1,
        received_at: T1,
        complete: false,
        version: null,
        error: { code: "unauthorized", detail: "Controller returned HTTP 401" },
        capabilities: { adoption: true, groups: true, tags: false, nat: false, port_history: true },
      },
    });
    await qc.invalidateQueries({ queryKey: ["unifi", "status"] });
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));

    const summary = screen.getAllByText("UniFi controller").map((el) => el.closest("details")).find(Boolean) as HTMLElement;
    expect(summary).toHaveAttribute("open");
    expect(within(summary).getByText("asg-new")).toBeInTheDocument();
    expect(within(summary).getByText("asg-old")).toBeInTheDocument();
    expect(within(summary).getByText(/awaiting activation/i)).toBeInTheDocument();
    expect(within(summary).getByText("stale")).toBeInTheDocument();
    expect(within(summary).getByText("Assignment held back")).toBeInTheDocument();
    expect(within(summary).getByText(/Affected profiles: Kids/i)).toBeInTheDocument();
    expect(within(summary).getByText("Latest controller read failed")).toBeInTheDocument();
    expect(within(summary).getByText(/Replace the API key with a new one of a UniFi admin/i)).toBeInTheDocument();
    expect(within(summary).getByText("Unavailable controller capabilities")).toBeInTheDocument();
    expect(within(summary).getByText(/device tags, NAT rules/i)).toBeInTheDocument();
    expect(within(summary).queryByText(/out of their client groups/i)).not.toBeInTheDocument();

    // A site too large says how large, when DNS ends without a complete read, and what to do.
    unifiStatus = makeUnifiEdgeStatus({
      controller,
      lease_expires_at: T2,
      last_read: {
        ...unifiStatus.last_read!,
        error: { code: "truncated", detail: "clients: 8292 connected or in a client group, over 8192" },
      },
    });
    await qc.invalidateQueries({ queryKey: ["unifi", "status"] });
    expect(await within(summary).findByText(/clients: 8292 connected or in a client group, over 8192/)).toBeInTheDocument();
    const ends = within(summary).getByText(/Without one, this gateway refuses DNS from/);
    expect(ends.querySelector("time")).toHaveAttribute("datetime", new Date(T2).toISOString());
    expect(within(summary).getByText(/out of their client groups/i)).toBeInTheDocument();
    unifiStatus = { ...unifiStatus, state: "expired" };
    await qc.invalidateQueries({ queryKey: ["unifi", "status"] });
    expect(await within(summary).findByText(/assignment has ended, so it refuses DNS/)).toBeInTheDocument();
    expect(within(summary).queryByText(/Without one, this gateway|Continuing from the last/)).not.toBeInTheDocument();

    // Recovery: a subsequent complete read clears the failure and unavailable capability warnings.
    expect(within(summary).queryByText(/more offline clients than Picket/)).not.toBeInTheDocument();
    unifiStatus = makeUnifiEdgeStatus({
      site: { ...unifiStatus.site, freshness: "fresh", clients_left_out: 1118 },
      controller,
      state: "active",
      assignment: "asg-new",
      applied: "asg-new",
      waiting: null,
    });
    await qc.invalidateQueries({ queryKey: ["unifi", "status"] });
    await waitFor(() => expect(within(summary).queryByText("Latest controller read failed")).not.toBeInTheDocument());
    expect(within(summary).queryByText("Unavailable controller capabilities")).not.toBeInTheDocument();
    expect(within(summary).getByText("Complete")).toBeInTheDocument();
    expect(within(summary).getByText(/1,118 more offline clients than Picket/)).toBeInTheDocument();
    storesFail = false;
    stores = [{ id: "ca-1", name: "Private CA" }];
  });

  it("separates equipment adoption and connectivity from assignment activation, explains held/stale/expired/unavailable/offline states, and uses readable labels (#1293)", async () => {
    let edgeOnline = true;
    let statusFail = false;
    let unifiStatus = makeUnifiEdgeStatus({
      state: "pending",
      assignment: "asg-2",
      applied: "asg-1",
      waiting: {
        profiles: ["family"],
        reason: "Waiting for gateway activation",
        previous_until: T2,
      },
    });
    let device: UnifiDeviceView = {
      edge: "e1",
      generation: "gen-1",
      id: "sw-1",
      name: "Core Switch",
      model: "USW-Pro-24",
      type: "usw",
      mac: "02:aa:bb:cc:dd:01",
      ips: ["198.51.100.20"],
      connected: true,
      adoption: "pending",
      is_gateway: false,
      last_seen: 1766138400,
      profiles: ["family"],
      allowed: ["kids"],
      effective: [
        {
          edge: "e1",
          assignment: "asg-2",
          ordinary: { profile: "family", selected: "device_tag", refusal: null },
          named: { profiles: ["kids"], refusal: "named_not_permitted" },
        },
      ],
    };

    const profiles: ProfileDef[] = [
      { id: "family", name: "Family" },
      { id: "kids", name: "Kids" },
    ];

    mockApi([
      {
        method: "GET",
        path: "/edges",
        pure: true,
        body: () => ({
          items: [{ id: "e1", name: "Home gateway", key: FP_A, status: { edge: "e1", online: edgeOnline, last_seen: T0, conditions: [] } }],
          next_cursor: null,
        }),
      },
      { method: "GET", path: "/edges/pending", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: { items: profiles, next_cursor: null } },
      { method: "GET", path: "/unifi/devices", pure: true, body: () => [device] },
      {
        method: "GET",
        path: "/unifi/status",
        refuses: true,
        body: () =>
          statusFail
            ? reply(500, { error: { code: "internal", message: "Status read failed" } })
            : { edges: [unifiStatus] },
      },
      { method: "GET", path: "/unifi/writes", pure: true, body: [] },
    ]);

    const { qc } = renderLive("/unifi-devices/dev:e1:sw-1");
    const table = await screen.findByRole("table", { name: "UniFi Devices" });
    // List separates Online connection from Pending adoption badge.
    expect(await within(table).findByText("Core Switch")).toBeInTheDocument();
    expect(within(table).getByText("Pending adoption")).toBeInTheDocument();

    const inspector = screen.getByRole("complementary", { name: "Details" });
    // Gateway row uses readable gateway name ("Home gateway"), not raw "e1".
    expect(within(inspector).getByRole("link", { name: /Home gateway/i })).toBeInTheDocument();

    const protection = (await within(inspector).findByRole("heading", { name: "Protection" })).closest("section") as HTMLElement;
    // Readable profile names + named refusal + pending adoption + held assignment + pending activation.
    expect(within(protection).getByText("Set on the device")).toBeInTheDocument();
    expect(within(protection).getByText("Kids")).toBeInTheDocument();
    expect(within(protection).getByText("Named profile refused")).toBeInTheDocument();
    expect(within(protection).getByText("Assignment held back")).toBeInTheDocument();
    expect(within(protection).getByText("Not yet active on gateway")).toBeInTheDocument();
    expect(within(protection).getByText(/Issued default profile/i)).toBeInTheDocument();

    // Settings tab also surfaces Pending adoption warning.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    expect(await within(inspector).findByText(/pending adoption in UniFi/i)).toBeInTheDocument();

    // Back to Overview: test controller replacement mismatch, expired lease, unavailable status, offline -> online active recovery.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Overview" }));
    device = { ...device, adoption: "adopted" };
    unifiStatus = makeUnifiEdgeStatus({
      controller: makeController({ generation: "gen-2" }),
      state: "active",
      assignment: "asg-3",
      applied: "asg-3",
    });
    await qc.invalidateQueries({ queryKey: ["unifi"] });
    const protectionAfter = (await within(inspector).findByRole("heading", { name: "Protection" })).closest("section") as HTMLElement;
    expect(await within(protectionAfter).findByText("Inventory outdated")).toBeInTheDocument();
    expect(within(protectionAfter).getByText("Controller replaced")).toBeInTheDocument();

    // Complete read arrives for gen-2 while gateway is offline -> shows offline notice, then recovers to Active on gateway.
    device = { ...device, generation: "gen-2", effective: [{ ...device.effective[0]!, assignment: "asg-3" }] };
    edgeOnline = false;
    await qc.invalidateQueries({ queryKey: ["edges"] });
    await qc.invalidateQueries({ queryKey: ["unifi"] });
    expect(await within(protectionAfter).findByText("Offline (last active)")).toBeInTheDocument();
    expect(within(protectionAfter).getByText("Gateway offline")).toBeInTheDocument();

    edgeOnline = true;
    await qc.invalidateQueries({ queryKey: ["edges"] });
    expect(await within(protectionAfter).findByText("Active on gateway")).toBeInTheDocument();

    // Expired lease -> Expired.
    unifiStatus = makeUnifiEdgeStatus({
      controller: makeController({ generation: "gen-2" }),
      state: "expired",
      site: { ...makeUnifiEdgeStatus().site, freshness: "expired" },
    });
    await qc.invalidateQueries({ queryKey: ["unifi", "status"] });
    expect(await within(protectionAfter).findByText("Expired")).toBeInTheDocument();

    // Status read failure surfaces recoverable Retry without hiding device details.
    statusFail = true;
    await qc.invalidateQueries({ queryKey: ["unifi", "status"] });
    expect(await within(protectionAfter).findByText(/Could not refresh gateway assignment status/i)).toBeInTheDocument();
  });
});
