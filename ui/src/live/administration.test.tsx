import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import openapi from "@/api/openapi.json";
import { makeQueryClient } from "@/lib/query-client";
import { saveBar } from "@/test/save-bar";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { HOME_CA_PEM } from "@/test/home-ca";
import { LiveApp } from "./app";
import { edgeDnsPortDefaults } from "./defaults";
import { RESTART_SETTING_PATHS, settingRequiresRestart } from "./restart-guidance";

const [ROOT_PEM] = [...HOME_CA_PEM.matchAll(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g)].map(
  (m) => m[0],
);

interface SchemaObj {
  $ref?: string;
  properties?: Record<string, SchemaObj>;
  anyOf?: SchemaObj[];
  oneOf?: SchemaObj[];
  allOf?: SchemaObj[];
  "x-picket"?: { applies?: string };
}

function collectRestartPathsFromOpenApi(): string[] {
  const schemas = openapi.components.schemas as unknown as Record<string, SchemaObj>;
  const found: string[] = [];

  function resolve(node: SchemaObj | undefined): SchemaObj | undefined {
    if (!node) return undefined;
    if (node.$ref?.startsWith("#/components/schemas/")) {
      const target = schemas[node.$ref.slice("#/components/schemas/".length)];
      return target ? { ...target, ...node, $ref: undefined } : node;
    }
    return node;
  }

  function walk(node: SchemaObj | undefined, prefix: string) {
    const cur = resolve(node);
    if (!cur) return;
    if (cur["x-picket"]?.applies === "restart" && prefix) {
      found.push(prefix);
    }
    if (cur.properties) {
      for (const [key, child] of Object.entries(cur.properties)) {
        walk(child, prefix ? `${prefix}.${key}` : key);
      }
    }
    for (const branch of [...(cur.anyOf ?? []), ...(cur.oneOf ?? []), ...(cur.allOf ?? [])]) {
      if (branch.$ref) walk(branch, prefix);
    }
  }

  walk(schemas.Settings, "");
  return found.toSorted((a, b) => a.localeCompare(b));
}

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function adminIdentity(overrides: Record<string, unknown> = {}) {
  return {
    instance_id: "inst-admin-1",
    version: "0.2.0",
    dataset: "ds-admin-1",
    boot_id: "boot-a",
    started_at: "2026-12-20T00:00:00Z",
    fingerprint: "SHA256:corefingerprint1234",
    lanca_fingerprint: "SHA256:rootfp1",
    lanca_zones: ["home.arpa"],
    plain_http: false,
    services: {
      downloads: "https://picket.home.arpa:8444",
      root: "https://192.0.2.10:8444",
      downloads_http: null,
      metrics: null,
      edge_api: "https://192.0.2.10:7443",
    },
    ...overrides,
  };
}

function adminSettings(overrides: Record<string, unknown> = {}) {
  return {
    version: "v1",
    stored: [] as string[],
    read_only: [] as string[],
    release_keys: [],
    lanca: {
      fingerprint: "SHA256:rootfp1",
      zones: ["home.arpa"],
      created_at: "2026-12-01T00:00:00Z",
      download: "/lanca/ca.crt",
      pem: ROOT_PEM ?? "",
      clock_synced: true,
      listeners: [],
    },
    settings: {
      web: {
        port: 8443,
        tls: "managed",
        names: ["picket.home.arpa"],
        addresses: [] as string[],
        bind: null as string | null,
        cert_file: null as string | null,
        key_file: null as string | null,
        session_idle: "1h",
        session_lifetime: "12h",
      },
      downloads: { port: 8444, bind: null as string | null, http_port: null as number | null, public_url: null as string | null },
      edge_api: { port: 7443, bind: null as string | null },
      edge_dns: { name: "dns.home.arpa", port: 5335, dot_port: 853, doh_port: 9853 },
      lanca: { zones: ["home.arpa"] },
      retention: { short_term: "3d", long_term: "60d", raw_downloads_previous: 2 },
      feeds: { max_download_mib: 256, max_per_provider: 50 },
      firewall: { grace_s: 120 },
      dnssec: { audit: { enabled: true }, group: null, dedupe_window: "1d", max_per_minute: 120 },
      crosscheck: { enabled: false, group: null, dedupe_window: "1d", max_per_minute: 60, negative: true, sinkhole: true },
      resolver: "system",
      metrics: { enabled: false, port: 9464, bind: null as string | null },
      safety_checks: { security: ["warn-common"], privacy: [], mixed: [] },
    },
    ...overrides,
  };
}

describe("OpenAPI restart metadata inventory (#738, #1313, #1314)", () => {
  it("matches all 13 x-picket.applies=restart fields and excludes immediate/disabled controls", () => {
    const openApiRestartFields = collectRestartPathsFromOpenApi();
    const uiRestartFields = [...RESTART_SETTING_PATHS].toSorted((a, b) => a.localeCompare(b));

    expect(openApiRestartFields).toHaveLength(13);
    expect(uiRestartFields).toEqual(openApiRestartFields);

    // Every marked restart field requires a restart when active (including the 4 binds and downloads.http_port).
    for (const path of openApiRestartFields) {
      expect(settingRequiresRestart(path, true, true), path).toBe(true);
    }

    // Immediate hostname changes and a stored disabled metrics port/bind of 0 do not require a restart.
    expect(settingRequiresRestart("web.names", false, false)).toBe(false);
    expect(settingRequiresRestart("web.addresses", false, false)).toBe(false);
    expect(settingRequiresRestart("metrics.port", false, false)).toBe(false);
    expect(settingRequiresRestart("metrics.bind", false, false)).toBe(false);
    expect(settingRequiresRestart("metrics.enabled", false, true)).toBe(true);
    expect(settingRequiresRestart("metrics.enabled", true, false)).toBe(true);
  });
});

describe("Session limits exact durations, bounds, and immediate-expiry warnings (#1239)", () => {
  it("displays exact saved 330s as 5m30s, marks 6m dirty, preserves 330s on unrelated edits, and checks bounds", async () => {
    let idle = "330s";
    let lifetime = "24h";
    let stored = ["web.session_idle", "web.session_lifetime"];
    const puts: unknown[] = [];

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => adminIdentity() },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => {
          const v = adminSettings({ stored });
          v.settings.web.session_idle = idle;
          v.settings.web.session_lifetime = lifetime;
          return v;
        },
      },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          puts.push(c.body);
          const web = (c.body as { web?: { session_idle?: string | null; session_lifetime?: string | null } }).web;
          if (web && "session_idle" in web) {
            idle = web.session_idle ?? "1h";
            stored = web.session_idle === null ? stored.filter((k) => k !== "web.session_idle") : [...new Set([...stored, "web.session_idle"])];
          }
          if (web && "session_lifetime" in web) {
            lifetime = web.session_lifetime ?? "12h";
            stored = web.session_lifetime === null ? stored.filter((k) => k !== "web.session_lifetime") : [...new Set([...stored, "web.session_lifetime"])];
          }
          const v = adminSettings({ version: `v${puts.length + 1}`, stored });
          v.settings.web.session_idle = idle;
          v.settings.web.session_lifetime = lifetime;
          return v;
        },
      },
    ]);

    renderLive("/administration");
    const idleInput = await screen.findByLabelText<HTMLInputElement>("Idle timeout");
    const lifetimeInput = screen.getByLabelText<HTMLInputElement>("Maximum session");

    // Shows Core defaults and bounds alongside controls, and exact 5m30s without rounding to 6m.
    expect(screen.getByText(/Defaults: 1h idle \(5m–7d\) and 12h maximum \(idle–30d\)/)).toBeInTheDocument();
    expect(idleInput.value).toBe("5m30s");
    expect(lifetimeInput.value).toBe("1d");

    // Unrelated edit to Maximum session leaves 330s untouched in the patch.
    fireEvent.change(lifetimeInput, { target: { value: "30d" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(puts.at(-1)).toEqual({ web: { session_lifetime: "30d" } });
    expect(idleInput.value).toBe("5m30s");

    // Entering 6m is treated as dirty (not equal to 5m30s) and saves 6m.
    fireEvent.change(idleInput, { target: { value: "6m" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(puts.at(-1)).toEqual({ web: { session_idle: "6m" } });

    // Rejects invalid bounds and combinations without issuing PUT /settings.
    const countBeforeInvalid = puts.length;
    for (const badIdle of ["4m59s", "7d1s", "1.5h"]) {
      fireEvent.change(idleInput, { target: { value: badIdle } });
      fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
      await waitFor(() => expect(document.querySelector(".field-error")).not.toBeNull());
    }
    fireEvent.change(idleInput, { target: { value: "5m" } });
    fireEvent.change(lifetimeInput, { target: { value: "4m" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(/must be at least web\.session_idle/i)).toBeInTheDocument();
    // The error is about both limits, so changing the other one takes it away too.
    fireEvent.change(idleInput, { target: { value: "6m" } });
    expect(screen.queryByText(/must be at least web\.session_idle/i)).toBeNull();

    fireEvent.change(lifetimeInput, { target: { value: "30d1s" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(/at most 30d/i)).toBeInTheDocument();
    expect(puts).toHaveLength(countBeforeInvalid);

    // Valid exact boundaries save cleanly (5m idle, 7d idle / 7d lifetime).
    fireEvent.change(idleInput, { target: { value: "7d" } });
    fireEvent.change(lifetimeInput, { target: { value: "7d" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(puts.at(-1)).toEqual({ web: { session_idle: "7d", session_lifetime: "7d" } });
  });

  it("warns before save when shortening or resetting Maximum session would expire the current session, including after elapsed time", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const baseNow = Date.parse("2026-12-20T14:00:00Z");
      vi.setSystemTime(baseNow);
      // Session created 13h ago: resetting 24h -> 12h default will expire it immediately.
      const created13hAgo = new Date(baseNow - 13 * 3600_000).toISOString();

      mockApi([
        {
          method: "GET",
          path: "/session",
          pure: true,
          body: () => ({
            id: "sess-expiry-test",
            user: "admin",
            provider: "local",
            created_at: created13hAgo,
            expires_at: new Date(baseNow + 11 * 3600_000).toISOString(),
            idle_timeout_s: 3600,
          }),
        },
        { method: "GET", path: "/identity", pure: true, body: () => adminIdentity() },
        {
          method: "GET",
          path: "/settings",
          pure: true,
          body: () => {
            const v = adminSettings({ stored: ["web.session_lifetime"] });
            v.settings.web.session_lifetime = "24h";
            return v;
          },
        },
      ]);

      renderLive("/administration");
      const lifetimeInput = await screen.findByLabelText<HTMLInputElement>("Maximum session");
      expect(screen.queryByText("This session will end immediately")).not.toBeInTheDocument();

      // Resetting Maximum session back to 12h default triggers immediate-expiry warning.
      fireEvent.click(screen.getByRole("button", { name: "Reset Maximum session to default" }));
      expect(screen.getByText("This session will end immediately")).toBeInTheDocument();
      expect(screen.getByText(/longer than 12h/i)).toBeInTheDocument();

      // Cancelling clears the warning.
      fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
      expect(screen.queryByText("This session will end immediately")).not.toBeInTheDocument();

      // Setting 13h1m does not warn yet, then advancing the clock by 2 minutes reveals the warning before save.
      fireEvent.change(lifetimeInput, { target: { value: "13h1m" } });
      expect(screen.queryByText("This session will end immediately")).not.toBeInTheDocument();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2 * 60_000);
      });
      expect(screen.getByText("This session will end immediately")).toBeInTheDocument();
      expect(screen.getByText(/longer than 13h1m/i)).toBeInTheDocument();

      // Reverting to 24h clears the warning.
      fireEvent.change(lifetimeInput, { target: { value: "1d" } });
      expect(screen.queryByText("This session will end immediately")).not.toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("Access, advertised addresses, bind addresses, plain-HTTP port, and restart guidance (#1313, #1314)", () => {
  it("normalizes web.addresses, validates bind addresses and downloads.http_port, and links enrolment guidance", async () => {
    let state = adminSettings();
    const puts: unknown[] = [];

    mockApi([
      {
        method: "GET",
        path: "/identity",
        pure: true,
        body: () => adminIdentity({ services: { downloads: "", root: "", downloads_http: null, metrics: null, edge_api: null } }),
      },
      { method: "GET", path: "/settings", pure: true, body: () => state },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          puts.push(c.body);
          const b = c.body as {
            web?: { addresses?: string[] | null; bind?: string | null };
            downloads?: { bind?: string | null; http_port?: number | null };
            edge_api?: { bind?: string | null };
          };
          const next = structuredClone(state);
          next.version = `v${puts.length + 1}`;
          if (b.web?.addresses !== undefined) {
            next.settings.web.addresses = b.web.addresses ?? [];
            if (b.web.addresses === null) next.stored = next.stored.filter((k) => k !== "web.addresses");
            else next.stored = [...new Set([...next.stored, "web.addresses"])];
          }
          if (b.web?.bind !== undefined) next.settings.web.bind = b.web.bind;
          if (b.downloads?.bind !== undefined) next.settings.downloads.bind = b.downloads.bind;
          if (b.downloads?.http_port !== undefined) next.settings.downloads.http_port = b.downloads.http_port;
          if (b.edge_api?.bind !== undefined) next.settings.edge_api.bind = b.edge_api.bind;
          state = next;
          return next;
        },
      },
    ]);

    renderLive("/administration");
    const addrInput = await screen.findByLabelText<HTMLInputElement>("Advertised addresses");
    const accessSection = addrInput.closest("section")!;
    const webBindInput = screen.getByLabelText<HTMLInputElement>("Administration bind address");
    const dlHttpInput = screen.getByLabelText<HTMLInputElement>("Plain-HTTP downloads port");
    const edgeBindInput = screen.getByLabelText<HTMLInputElement>("Gateway bind address");
    const portsSection = webBindInput.closest("section")!;

    // Identity guidance links directly to Advertised addresses when edge_api URL is absent.
    const guidanceLink = screen.getByRole("link", { name: "Advertised addresses" });
    expect(guidanceLink.getAttribute("href")).toBe("/administration/advertised-addresses");

    // Rejects unspecified/multicast/broadcast web.addresses locally.
    fireEvent.change(addrInput, { target: { value: "::ffff:0.0.0.0" } });
    fireEvent.click(saveBar(accessSection).getByRole("button", { name: "Apply Changes" }));
    expect(await saveBar(accessSection).findByText(/not a unicast IP address/i)).toBeInTheDocument();
    expect(puts).toHaveLength(0);

    // Normalizes IPv4-mapped IPv6 and deduplicates on save.
    fireEvent.change(addrInput, { target: { value: "::ffff:192.0.2.50, 192.0.2.50, 2001:db8:0::10" } });
    fireEvent.click(saveBar(accessSection).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(puts.at(-1)).toEqual({ web: { addresses: ["192.0.2.50", "2001:db8::10"] } });

    // Rejects unspecified (::0.0.0.0), IPv4-mapped IPv6, and link-local IPv6 bind addresses.
    for (const badBind of ["::0.0.0.0", "::ffff:192.0.2.10", "fe80::1"]) {
      fireEvent.change(webBindInput, { target: { value: badBind } });
      fireEvent.click(saveBar(portsSection).getByRole("button", { name: "Apply Changes" }));
      await waitFor(() => expect(saveBar(portsSection).getByRole("alert")).toBeInTheDocument());
    }
    expect(puts).toHaveLength(1);

    // Rejects colliding downloads.http_port.
    fireEvent.change(webBindInput, { target: { value: "192.0.2.10" } });
    fireEvent.change(dlHttpInput, { target: { value: "8443" } });
    fireEvent.click(saveBar(portsSection).getByRole("button", { name: "Apply Changes" }));
    expect(await saveBar(portsSection).findByText(/must differ from administration port/i)).toBeInTheDocument();
    expect(puts).toHaveLength(1);
    // The error is about both ports, so changing the other one takes it away too.
    const webPortInput = screen.getByLabelText<HTMLInputElement>("Administration port");
    const savedWebPort = webPortInput.value;
    expect(within(portsSection).getAllByText(/must differ from administration port/i).length).toBeGreaterThan(0);
    fireEvent.change(webPortInput, { target: { value: "9443" } });
    expect(within(portsSection).queryByText(/must differ from administration port/i)).toBeNull();
    fireEvent.change(webPortInput, { target: { value: savedWebPort } });

    // Saves valid bind addresses and plain-HTTP downloads port with restart notice.
    fireEvent.change(dlHttpInput, { target: { value: "8080" } });
    fireEvent.change(edgeBindInput, { target: { value: "192.0.2.11" } });
    fireEvent.click(saveBar(portsSection).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(/restart Core to apply port changes/i)).toBeInTheDocument();
    expect(puts.at(-1)).toEqual({
      web: { bind: "192.0.2.10" },
      downloads: { http_port: 8080 },
      edge_api: { bind: "192.0.2.11" },
    });
  });

  it("persists TLS restart guidance and reconnect URL across return visits and clears after Core restarts", async () => {
    let bootId = "boot-a";
    let plainHttp = true;
    let state = adminSettings({ stored: ["web.tls"] });
    state.settings.web.tls = "off";

    mockApi([
      {
        method: "GET",
        path: "/identity",
        pure: true,
        body: () => adminIdentity({ boot_id: bootId, plain_http: plainHttp }),
      },
      { method: "GET", path: "/settings", pure: true, body: () => state },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          const b = c.body as { web?: { tls?: "managed" | "file" | "off" | null } };
          const next = structuredClone(state);
          next.version = "v2";
          if (b.web?.tls !== undefined) {
            next.settings.web.tls = b.web.tls ?? "managed";
            next.stored =
              b.web.tls === null
                ? next.stored.filter((k) => k !== "web.tls")
                : [...new Set([...next.stored, "web.tls"])];
          }
          state = next;
          return next;
        },
      },
    ]);

    const { qc } = renderLive("/administration");
    const resetTlsBtn = await screen.findByRole("button", { name: "Reset HTTPS certificate to default" });
    const accessSection = resetTlsBtn.closest("section")!;

    // Resetting web.tls from off -> managed default shows post-restart HTTPS reconnect URL and saves with restart guidance.
    fireEvent.click(resetTlsBtn);
    expect(within(accessSection).getByText(/https:\/\/picket\.home\.arpa:8443/)).toBeInTheDocument();
    fireEvent.click(saveBar(accessSection).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(/restart Core to apply certificate changes/i)).toBeInTheDocument();
    expect(within(accessSection).getByText("Restart Core to apply certificate changes")).toBeInTheDocument();

    // Returning to /admin before restart keeps the restart banner and copyable URL visible.
    fireEvent.click(screen.getByRole("link", { name: /^Settings/ }));
    await screen.findByRole("heading", { name: "Settings", level: 1 });
    fireEvent.click(screen.getByRole("link", { name: /^Administration/ }));
    await screen.findByRole("heading", { name: "Administration", level: 1 });
    expect(await screen.findByText("Restart Core to apply certificate changes")).toBeInTheDocument();

    // Once Core restarts (boot ID changes and plain_http matches), pending restart guidance clears automatically.
    bootId = "boot-b";
    plainHttp = false;
    await act(async () => {
      await qc.invalidateQueries();
    });
    await waitFor(() => expect(screen.queryByText("Restart Core to apply certificate changes")).not.toBeInTheDocument());
  });

  it("refuses names that Core's certificates can't cover, and a DoH and DoT name that Core uses itself", async () => {
    let state = adminSettings();
    const puts: unknown[] = [];
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: adminIdentity() },
      { method: "GET", path: "/settings", pure: true, body: () => state },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          puts.push(c.body);
          const b = c.body as { web?: { names?: string[] }; edge_dns?: { name?: string } };
          const next = structuredClone(state);
          next.version = `v${puts.length + 1}`;
          if (b.web?.names) next.settings.web.names = b.web.names;
          if (b.edge_dns?.name !== undefined) next.settings.edge_dns.name = b.edge_dns.name;
          state = next;
          return next;
        },
      },
    ]);
    renderLive("/administration");
    const names = await screen.findByLabelText<HTMLInputElement>("Core hostnames");
    const dns = screen.getByLabelText<HTMLInputElement>("Encrypted DNS hostname");
    const section = names.closest("section")!;
    const apply = () => fireEvent.click(saveBar(section).getByRole("button", { name: "Apply Changes" }));
    const refused = async (input: HTMLInputElement, value: string, why: RegExp) => {
      const saved = input.value;
      fireEvent.change(input, { target: { value } });
      apply();
      expect(await screen.findByText(why), value).toBeInTheDocument();
      fireEvent.change(input, { target: { value: saved } });
      await waitFor(() => expect(screen.queryByText(why)).not.toBeInTheDocument());
    };

    for (const name of ["picket.example.com", "picket.home.arpa, other.example.com", "my_picket!.home.arpa", "nothome.arpa"]) {
      await refused(names, name, /^Use hostnames under a permitted LAN CA zone \(home\.arpa\)/);
    }
    for (const name of ["dns.example.com", "d_ns!.home.arpa", "nothome.arpa"]) {
      await refused(dns, name, /^Use a DNS hostname under a permitted LAN CA zone \(home\.arpa\)/);
    }
    // Core's own name, the domain that it is in, and the zone itself.
    fireEvent.change(names, { target: { value: "core.lan.home.arpa" } });
    for (const name of ["core.lan.home.arpa", "lan.home.arpa", "home.arpa"]) {
      await refused(dns, name, /wildcard certificate cannot cover Core/);
    }
    expect(puts).toHaveLength(0);

    fireEvent.change(names, { target: { value: " Core.Lan.home.arpa., core.lan.home.arpa second.home.arpa" } });
    fireEvent.change(dns, { target: { value: "Secure.home.arpa." } });
    apply();
    await waitFor(() => expect(puts).toHaveLength(1));
    expect(puts[0]).toMatchObject({
      web: { names: ["core.lan.home.arpa", "second.home.arpa"] },
      edge_dns: { name: "secure.home.arpa" },
    });
  });
});

describe("Settings conflicts with failed reload and sibling Access/Core-ports saves (#1326 checklist #1 and #5)", () => {
  it("preserves draft and conflict when automatic refresh and Reload fail, recovers on Reload, and handles a second conflict", async () => {
    let serverVersion = "v1";
    let failGetSettings = false;
    let savedIdle = "1h";

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => adminIdentity() },
      {
        method: "GET",
        path: "/settings",
        refuses: true,
        body: () => {
          if (failGetSettings) return reply(503, { error: { code: "unavailable", message: "core busy" } });
          const v = adminSettings({ version: serverVersion, stored: savedIdle === "1h" ? [] : ["web.session_idle"] });
          v.settings.web.session_idle = savedIdle;
          return v;
        },
      },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: (c: Call) => {
          if (c.query.get("base_version") !== serverVersion) {
            return reply(409, { error: { code: "settings_changed", message: "settings changed elsewhere" } });
          }
          serverVersion = "v9";
          return adminSettings({ version: serverVersion });
        },
      },
    ]);

    renderLive("/administration");
    const idleInput = await screen.findByLabelText<HTMLInputElement>("Idle timeout");
    fireEvent.change(idleInput, { target: { value: "2h" } });

    // Concurrent write + failed automatic GET /settings refresh.
    serverVersion = "v2";
    savedIdle = "45m";
    failGetSettings = true;
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(await screen.findByText("Settings changed elsewhere")).toBeInTheDocument();
    expect(screen.getByText(/Could not refresh the latest settings automatically/i)).toBeInTheDocument();
    expect(idleInput.value).toBe("2h");

    // Clicking Reload settings while GET /settings still fails keeps draft and conflict visible and shows error.
    fireEvent.click(screen.getByRole("button", { name: "Reload settings" }));
    expect(await screen.findByText(/Could not reload settings:.*core busy/i)).toBeInTheDocument();
    expect(screen.getByText("Settings changed elsewhere")).toBeInTheDocument();
    expect(idleInput.value).toBe("2h");

    // Once GET /settings succeeds, Reload clears draft and displays fresh server values.
    failGetSettings = false;
    fireEvent.click(screen.getByRole("button", { name: "Reload settings" }));
    await waitFor(() => expect(screen.queryByText("Settings changed elsewhere")).not.toBeInTheDocument());
    expect(idleInput.value).toBe("45m");

    // A second conflict starts cleanly without stale reload errors.
    fireEvent.change(idleInput, { target: { value: "3h" } });
    serverVersion = "v3";
    failGetSettings = true;
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Settings changed elsewhere")).toBeInTheDocument();
    expect(screen.queryByText(/Could not reload settings/i)).not.toBeInTheDocument();
  });

  it("chains Access and Core ports sibling saves in both orders without self-conflict while still detecting external writes", async () => {
    for (const first of ["access", "ports"] as const) {
      let version = "v1";
      let state = adminSettings({ version });
      const baseVersions: (string | null)[] = [];

      mockApi([
        { method: "GET", path: "/identity", pure: true, body: () => adminIdentity() },
        { method: "GET", path: "/settings", pure: true, body: () => state },
        {
          method: "PUT",
          path: "/settings",
          refuses: true,
          body: (c: Call) => {
            const base = c.query.get("base_version");
            baseVersions.push(base);
            if (base !== null && base !== version) {
              return reply(409, { error: { code: "settings_changed", message: "settings changed elsewhere" } });
            }
            const b = c.body as { web?: { addresses?: string[] }; downloads?: { http_port?: number } };
            const next = structuredClone(state);
            version = `v${baseVersions.length + 1}`;
            next.version = version;
            if (b.web?.addresses) next.settings.web.addresses = b.web.addresses;
            if (b.downloads?.http_port) next.settings.downloads.http_port = b.downloads.http_port;
            state = next;
            return next;
          },
        },
      ]);

      const rendered = renderLive("/administration");
      const addrInput = await screen.findByLabelText<HTMLInputElement>("Advertised addresses");
      const dlHttpInput = screen.getByLabelText<HTMLInputElement>("Plain-HTTP downloads port");
      const accessSection = addrInput.closest("section")!;
      const portsSection = dlHttpInput.closest("section")!;

      fireEvent.change(addrInput, { target: { value: "192.0.2.50" } });
      fireEvent.change(dlHttpInput, { target: { value: "8080" } });

      if (first === "access") {
        fireEvent.click(saveBar(accessSection).getByRole("button", { name: "Apply Changes" }));
        await waitFor(() => expect(baseVersions).toEqual(["v1"]));
        expect(dlHttpInput.value).toBe("8080");
        fireEvent.click(saveBar(portsSection).getByRole("button", { name: "Apply Changes" }));
        await waitFor(() => expect(baseVersions).toEqual(["v1", "v2"]));
      } else {
        fireEvent.click(saveBar(portsSection).getByRole("button", { name: "Apply Changes" }));
        await waitFor(() => expect(baseVersions).toEqual(["v1"]));
        expect(addrInput.value).toBe("192.0.2.50");
        fireEvent.click(saveBar(accessSection).getByRole("button", { name: "Apply Changes" }));
        await waitFor(() => expect(baseVersions).toEqual(["v1", "v2"]));
      }
      expect(screen.queryByText("Settings changed elsewhere")).not.toBeInTheDocument();

      // An external concurrent write still triggers 409 conflict.
      fireEvent.change(addrInput, { target: { value: "192.0.2.51" } });
      version = "v-external";
      fireEvent.click(saveBar(accessSection).getByRole("button", { name: "Apply Changes" }));
      expect(await screen.findByText("Settings changed elsewhere")).toBeInTheDocument();

      rendered.unmount();
    }
  });

  it.each(["port", "hostname"])("uses the final saved hostname and port for reconnect when saving the %s first", async (first) => {
    let state = adminSettings({ stored: ["web.names"] });
    let startedAt = "2026-12-20T00:00:00Z";
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => adminIdentity({ started_at: startedAt }) },
      { method: "GET", path: "/settings", pure: true, body: () => state },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          const next = structuredClone(state);
          next.version = state.version === "v1" ? "v2" : "v3";
          Object.assign(next.settings.web, (c.body as { web: { port?: number; names?: string[] } }).web);
          state = next;
          return next;
        },
      },
    ]);

    const { qc } = renderLive("/administration");
    const port = await screen.findByLabelText("Administration port");
    const hostname = screen.getByLabelText("Core hostnames");
    fireEvent.change(port, { target: { value: "9443" } });
    fireEvent.change(hostname, { target: { value: "new.home.arpa" } });
    for (const field of first === "port" ? [port, hostname] : [hostname, port]) {
      const form = field.closest("form")!;
      fireEvent.click(saveBar(form).getByRole("button", { name: "Apply Changes" }));
      await waitFor(() => expect(form).not.toHaveAttribute("data-unsaved"));
    }

    // The wall-clock estimate can drift within the same process.
    startedAt = "2026-12-20T00:00:00.000001Z";
    await act(async () => {
      await qc.invalidateQueries();
    });
    const ports = within(port.closest("section")!);
    expect(await ports.findByText("https://new.home.arpa:9443")).toBeInTheDocument();
    expect(ports.queryByText("https://picket.home.arpa:9443")).not.toBeInTheDocument();
  });

  it("does not show false restart banners when downloads.public_url is configured and clears restart guidance when a change is reverted", async () => {
    let settings = adminSettings({
      version: "v1",
      stored: ["web.tls", "downloads.public_url"],
    });
    settings.settings.web.tls = "off";
    settings.settings.downloads = {
      ...settings.settings.downloads,
      port: 8444,
      public_url: "https://files.example",
    };
    const identity = adminIdentity({
      plain_http: true,
      services: {
        downloads: "https://files.example",
        root: "https://files.example",
        downloads_http: null,
        metrics: null,
        edge_api: "https://192.0.2.10:8445",
      },
    });

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => identity },
      { method: "GET", path: "/settings", pure: true, body: () => settings },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          const b = c.body as { web?: { port?: number } };
          const next = structuredClone(settings);
          next.version = next.version === "v1" ? "v2" : "v3";
          if (b.web?.port != null) next.settings.web.port = b.web.port;
          settings = next;
          return next;
        },
      },
    ]);

    renderLive("/administration");
    const webPortInput = await screen.findByLabelText<HTMLInputElement>("Administration port");

    // downloads.public_url (https://files.example -> port 443, https) must NOT trigger false
    // downloads.port or web.tls restart banners when running plain HTTP on port 8444.
    expect(screen.queryByText("Restart Core to apply downloads listener changes")).not.toBeInTheDocument();
    expect(screen.queryByText("Restart Core to apply certificate changes")).not.toBeInTheDocument();

    // Changing web.port records restart guidance + reconnect URL; reverting it back clears both.
    const portsSection = webPortInput.closest("section")!;
    fireEvent.change(webPortInput, { target: { value: "9443" } });
    fireEvent.click(saveBar(portsSection).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Restart Core to apply administration listener changes")).toBeInTheDocument();
    expect(screen.getByText(/9443/)).toBeInTheDocument();

    fireEvent.change(webPortInput, { target: { value: "8443" } });
    fireEvent.click(saveBar(portsSection).getByRole("button", { name: "Apply Changes" }));
    await waitFor(() =>
      expect(screen.queryByText("Restart Core to apply administration listener changes")).not.toBeInTheDocument(),
    );
  });
});

describe("Certificate restart guidance clears when the HTTPS mode is switched back (#1505)", () => {
  const TLS_BANNER = "Restart Core to apply certificate changes";
  const PORT_BANNER = "Restart Core to apply administration listener changes";
  const CERT = "/etc/picket/cert.pem";
  const KEY = "/etc/picket/key.pem";

  async function chooseOption(label: string, optionText: string) {
    fireEvent.click(await screen.findByRole("combobox", { name: label }));
    const opt = await screen.findByRole("option", { name: new RegExp(optionText, "i") });
    for (const event of ["pointerDown", "pointerUp", "click"] as const) fireEvent[event](opt);
    await waitFor(() => expect(screen.queryByRole("listbox")).not.toBeInTheDocument());
  }

  function mockTlsCore(tls: "managed" | "file") {
    let state = adminSettings();
    if (tls === "file") {
      state.settings.web.tls = "file";
      state.settings.web.cert_file = CERT;
      state.settings.web.key_file = KEY;
      state.stored = ["web.tls", "web.cert_file", "web.key_file"];
    }
    const puts: unknown[] = [];
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => adminIdentity() },
      { method: "GET", path: "/settings", pure: true, body: () => state },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          puts.push(c.body);
          const b = (
            c.body as {
              web?: { tls?: string | null; cert_file?: string | null; key_file?: string | null; port?: number | null };
            }
          ).web;
          const next = structuredClone(state);
          next.version = `v${puts.length + 1}`;
          if (b?.tls !== undefined) next.settings.web.tls = b.tls ?? "managed";
          if (b?.cert_file !== undefined) next.settings.web.cert_file = b.cert_file;
          if (b?.key_file !== undefined) next.settings.web.key_file = b.key_file;
          if (typeof b?.port === "number") next.settings.web.port = b.port;
          state = next;
          return next;
        },
      },
    ]);
    return puts;
  }

  async function apply(form: HTMLFormElement, puts: readonly unknown[]) {
    const before = puts.length;
    fireEvent.click(saveBar(form).getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(puts).toHaveLength(before + 1));
    await waitFor(() => expect(form).not.toHaveAttribute("data-unsaved"));
  }

  function enterFiles(cert: string, key: string) {
    fireEvent.change(screen.getByLabelText("Certificate file"), { target: { value: cert } });
    fireEvent.change(screen.getByLabelText("Private key file"), { target: { value: key } });
  }

  it("clears after managed -> file -> managed and keeps an unrelated pending listener change", async () => {
    const puts = mockTlsCore("managed");
    renderLive("/administration");
    const portInput = await screen.findByLabelText<HTMLInputElement>("Administration port");
    fireEvent.change(portInput, { target: { value: "9443" } });
    await apply(portInput.closest("form")!, puts);
    expect(await screen.findByText(PORT_BANNER)).toBeInTheDocument();

    const accessForm = screen.getByRole("combobox", { name: "HTTPS certificate" }).closest("form")!;
    await chooseOption("HTTPS certificate", "Certificate files on Core");
    enterFiles(CERT, KEY);
    await apply(accessForm, puts);
    expect(puts.at(-1)).toEqual({ web: { tls: "file", cert_file: CERT, key_file: KEY } });
    expect(await screen.findByText(TLS_BANNER)).toBeInTheDocument();

    await chooseOption("HTTPS certificate", "Managed by LAN CA");
    await apply(accessForm, puts);
    expect(puts.at(-1)).toEqual({ web: { tls: "managed", cert_file: null, key_file: null } });
    await waitFor(() => expect(screen.queryByText(TLS_BANNER)).not.toBeInTheDocument());
    expect(screen.getByText(PORT_BANNER)).toBeInTheDocument();
  });

  it("clears after file -> managed -> file with the same paths and stays pending with another path", async () => {
    const puts = mockTlsCore("file");
    renderLive("/administration");
    const accessForm = (await screen.findByRole("combobox", { name: "HTTPS certificate" })).closest("form")!;
    expect(screen.queryByText(TLS_BANNER)).not.toBeInTheDocument();

    await chooseOption("HTTPS certificate", "Managed by LAN CA");
    await apply(accessForm, puts);
    expect(puts.at(-1)).toEqual({ web: { tls: "managed", cert_file: null, key_file: null } });
    expect(await screen.findByText(TLS_BANNER)).toBeInTheDocument();

    // Leaving file mode cleared the stored paths: the same ones are entered again.
    await chooseOption("HTTPS certificate", "Certificate files on Core");
    enterFiles(CERT, KEY);
    await apply(accessForm, puts);
    expect(puts.at(-1)).toEqual({ web: { tls: "file", cert_file: CERT, key_file: KEY } });
    await waitFor(() => expect(screen.queryByText(TLS_BANNER)).not.toBeInTheDocument());

    // The same round trip with another certificate file is still a change for the running Core.
    await chooseOption("HTTPS certificate", "Managed by LAN CA");
    await apply(accessForm, puts);
    expect(await screen.findByText(TLS_BANNER)).toBeInTheDocument();
    await chooseOption("HTTPS certificate", "Certificate files on Core");
    enterFiles("/etc/picket/new-cert.pem", KEY);
    await apply(accessForm, puts);
    expect(puts.at(-1)).toEqual({ web: { tls: "file", cert_file: "/etc/picket/new-cert.pem", key_file: KEY } });
    expect(screen.getByText(TLS_BANNER)).toBeInTheDocument();
  });
});

describe("Gateway DNS ports", () => {
  function openPorts(refuse?: () => unknown, dns: Record<string, unknown> = {}, stored: string[] = []) {
    let state = adminSettings({ stored });
    Object.assign(state.settings.edge_dns, dns);
    const puts: { body: unknown; base: string | null }[] = [];
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => adminIdentity() },
      { method: "GET", path: "/settings", pure: true, body: () => state },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: (c: Call) => {
          puts.push({ body: c.body, base: c.query.get("base_version") });
          const refused = refuse?.();
          if (refused) return refused;
          const { edge_dns } = c.body as { edge_dns: Record<string, number | null> };
          const next = structuredClone(state);
          next.version = `v${puts.length + 1}`;
          for (const [key, port] of Object.entries(edge_dns)) {
            const path = `edge_dns.${key}`;
            next.stored = next.stored.filter((k) => k !== path);
            if (port !== null) next.stored.push(path);
            Object.assign(next.settings.edge_dns, { [key]: port ?? edgeDnsPortDefaults[key as keyof typeof edgeDnsPortDefaults] });
          }
          state = next;
          return next;
        },
      },
    ]);
    renderLive("/administration");
    return puts;
  }
  const field = (name: string) => screen.findByLabelText<HTMLInputElement>(name);
  const apply = (input: HTMLElement) =>
    fireEvent.click(saveBar(input.closest("section")!).getByRole("button", { name: "Apply Changes" }));

  it("has Core's defaults", () => {
    const { port, dot_port, doh_port } = openapi.components.schemas.Settings.properties.edge_dns.default;
    expect(edgeDnsPortDefaults).toEqual({ port, dot_port, doh_port });
  });

  it("saves only the changed port, says what it means for DNS, and goes back to the default", async () => {
    const puts = openPorts();
    const dns = await field("Gateway DNS port");
    expect(dns).toHaveValue(5335);
    expect(await field("Gateway DNS over TLS port")).toHaveValue(853);
    expect(await field("Gateway DNS over HTTPS port")).toHaveValue(9853);
    for (const port of [5335, 853, 9853]) expect(screen.getByText(`Default: ${port}`)).toBeInTheDocument();

    fireEvent.change(dns, { target: { value: "5400" } });
    expect(screen.getByText("DNS goes on during the change")).toBeInTheDocument();
    expect(screen.queryByText("Update devices that use encrypted DNS")).not.toBeInTheDocument();
    apply(dns);
    expect(await screen.findByText(/gateways move to the new ports by themselves/)).toBeInTheDocument();
    expect(puts).toEqual([{ body: { edge_dns: { port: 5400 } }, base: "v1" }]);
    expect(await field("Gateway DNS port")).toHaveValue(5400);

    fireEvent.click(screen.getByRole("button", { name: "Reset Gateway DNS port to default" }));
    apply(await field("Gateway DNS port"));
    await waitFor(() => expect(puts).toHaveLength(2));
    expect(puts[1]?.body).toEqual({ edge_dns: { port: null } });
  });

  it("warns about devices when an encrypted DNS port changes, and refuses what isn't a port", async () => {
    const puts = openPorts();
    const doh = await field("Gateway DNS over HTTPS port");
    fireEvent.change(doh, { target: { value: "70000" } });
    expect(screen.getByText("Update devices that use encrypted DNS")).toBeInTheDocument();
    expect(screen.queryByText("DNS goes on during the change")).not.toBeInTheDocument();
    apply(doh);
    expect((await screen.findAllByText("Gateway DNS over HTTPS port must be between 1 and 65535.")).length).toBeGreaterThan(0);
    expect(puts).toHaveLength(0);
  });

  it("warns that DNS stops when an encrypted port takes the one plain DNS uses now", async () => {
    openPorts();
    fireEvent.change(await field("Gateway DNS port"), { target: { value: "9853" } });
    fireEvent.change(await field("Gateway DNS over HTTPS port"), { target: { value: "5335" } });
    expect(screen.getByText("DNS stops during this change")).toBeInTheDocument();
    expect(screen.queryByText("DNS goes on during the change")).not.toBeInTheDocument();
    fireEvent.change(await field("Gateway DNS over HTTPS port"), { target: { value: "9443" } });
    expect(screen.queryByText("DNS stops during this change")).not.toBeInTheDocument();
    expect(screen.getByText("DNS goes on during the change")).toBeInTheDocument();
  });

  it("shows Core's answer at the port that clashes with another", async () => {
    openPorts(() =>
      reply(422, {
        error: {
          code: "invalid",
          message: "invalid settings",
          issues: [
            {
              severity: "error",
              entity: "settings",
              id: "edge_dns.dot_port",
              field: null,
              code: "bad_setting",
              message: "the edges' DoT port must differ from the edges' DNS port",
            },
          ],
        },
      }),
    );
    const dot = await field("Gateway DNS over TLS port");
    fireEvent.change(dot, { target: { value: "5335" } });
    apply(dot);
    const row = dot.closest("fieldset")!.parentElement!;
    expect(await within(row).findByText(/must differ from the edges' DNS port/)).toBeInTheDocument();
    expect(dot).toHaveValue(5335);
  });

  it("warns also when a reset takes the port plain DNS uses now, and not while encrypted DNS is off", async () => {
    openPorts(undefined, { port: 9853, doh_port: 9443 }, ["edge_dns.port", "edge_dns.doh_port"]);
    fireEvent.click(await screen.findByRole("button", { name: "Reset Gateway DNS port to default" }));
    expect(screen.getByText("DNS goes on during the change")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reset Gateway DNS over HTTPS port to default" }));
    expect(screen.getByText("DNS stops during this change")).toBeInTheDocument();
  });

  it("has nothing to say about encrypted DNS while it is off", async () => {
    openPorts(undefined, { name: " " });
    fireEvent.change(await field("Gateway DNS port"), { target: { value: "9853" } });
    fireEvent.change(await field("Gateway DNS over HTTPS port"), { target: { value: "5335" } });
    expect(screen.getByText("DNS goes on during the change")).toBeInTheDocument();
    expect(screen.queryByText("DNS stops during this change")).not.toBeInTheDocument();
    expect(screen.queryByText("Update devices that use encrypted DNS")).not.toBeInTheDocument();
  });

  it("keeps the edit when the settings changed elsewhere, and saves it over them only when asked", async () => {
    let refuse = true;
    const puts = openPorts(() =>
      refuse ? reply(409, { error: { code: "settings_changed", message: "settings changed elsewhere" } }) : undefined,
    );
    const dns = await field("Gateway DNS port");
    fireEvent.change(dns, { target: { value: "5400" } });
    apply(dns);
    const conflict = (await screen.findByText("Settings changed elsewhere")).closest<HTMLElement>("[role=alert]")!;
    expect(within(conflict).getByText("DNS goes on during the change")).toBeInTheDocument();
    refuse = false;
    fireEvent.click(within(conflict).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(puts).toHaveLength(2));
    expect(puts[1]).toEqual({ body: { edge_dns: { port: 5400 } }, base: null });
  });
});
