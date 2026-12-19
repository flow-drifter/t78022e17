import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import openapi from "@/api/openapi.json";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import { SETTING_DEFAULTS, corePortDefaults } from "./defaults";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function baseIdentity(overrides: Record<string, unknown> = {}) {
  return {
    instance_id: "inst-996",
    version: "0.1.0",
    dataset: "ds-1",
    fingerprint: "SHA256:corefingerprint1234567890",
    lanca_fingerprint: "SHA256:rootfp1",
    lanca_zones: ["home.arpa"],
    plain_http: false,
    services: {
      downloads: "https://picket.home.arpa:8444",
      root: "https://192.0.2.10:8444",
      downloads_http: "http://192.0.2.10:8080",
      metrics: null,
      edge_api: "https://192.0.2.10:7443",
    },
    ...overrides,
  };
}

function baseSettingsView(overrides: Record<string, unknown> = {}) {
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
      pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
      clock_synced: true,
      listeners: [
        { edge_id: "e-1", edge_name: "Home gateway", listener: "doh", state: "current", root: "SHA256:rootfp1" },
        { edge_id: "e-1", edge_name: "Home gateway", listener: "dot", state: "other_root", root: "SHA256:oldroot" },
      ],
    },
    settings: {
      web: {
        port: 8443,
        tls: "managed",
        names: ["picket.home.arpa"],
        addresses: [],
        bind: null,
        cert_file: null,
        key_file: null,
        session_idle: "1h",
        session_lifetime: "12h",
      },
      downloads: { port: 8444, bind: null, http_port: null, public_url: null },
      edge_api: { port: 7443, bind: null },
      edge_dns: { name: "dns.home.arpa", port: 5335, dot_port: 853, doh_port: 9853 },
      lanca: { zones: ["home.arpa"] },
      retention: { short_term: "3d", long_term: "60d", raw_downloads_previous: 2 },
      feeds: { max_download_mib: 256, max_per_provider: 50 },
      dnssec: { audit: { enabled: true }, group: "cloudflare", dedupe_window: "1d", max_per_minute: 120 },
      crosscheck: { enabled: false, group: null, dedupe_window: "1d", max_per_minute: 60, negative: true, sinkhole: true },
      resolver: "system",
      metrics: { enabled: false, port: 9464, bind: null },
    },
    ...overrides,
  };
}

describe("live #996 administration, settings, LAN CA, backup, and resources", () => {
  it("matches Core's OpenAPI schema defaults for service ports and settings", () => {
    const props = openapi.components.schemas.Settings.properties;
    expect(corePortDefaults).toEqual({
      web: props.web.default.port,
      downloads: props.downloads.default.port,
      edge_api: props.edge_api.default.port,
      metrics: props.metrics.default.port,
    });
    expect(SETTING_DEFAULTS["retention.short_term"]).toBe(props.retention.default.short_term);
    expect(SETTING_DEFAULTS["retention.long_term"]).toBe(props.retention.default.long_term);
    expect(SETTING_DEFAULTS["feeds.max_download_mib"]).toBe(String(props.feeds.default.max_download_mib));
    expect(SETTING_DEFAULTS["feeds.max_per_provider"]).toBe(String(props.feeds.default.max_per_provider));
    expect(SETTING_DEFAULTS["dnssec.audit.enabled"]).toBe(props.dnssec.default.audit.enabled);
    expect(SETTING_DEFAULTS["dnssec.group"]).toBe(props.dnssec.default.group);
    expect(SETTING_DEFAULTS["dnssec.max_per_minute"]).toBe(String(props.dnssec.default.max_per_minute));
    expect(SETTING_DEFAULTS["crosscheck.enabled"]).toBe(props.crosscheck.default.enabled);
    expect(SETTING_DEFAULTS["metrics.enabled"]).toBe(props.metrics.default.enabled);
    expect(SETTING_DEFAULTS["metrics.port"]).toBe(String(props.metrics.default.port));
  });

  it("shows Core-reported enrolment/downloads URLs, validates distinct ports, and preserves lockout warnings on 409 overwrite", async () => {
    let version = "v1";
    let webPort = 8443;
    let downloadsPort = 8444;
    let stored: string[] = [];

    const api = mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => {
          const v = baseSettingsView({ version, stored });
          v.settings.web.port = webPort;
          v.settings.downloads.port = downloadsPort;
          return v;
        },
      },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: (c: Call) => {
          const base = c.query.get("base_version");
          if (base !== null && base !== version) {
            return reply(409, { error: { code: "settings_changed", message: "settings changed elsewhere" } });
          }
          const b = c.body as { web?: { port?: number | null }; downloads?: { port?: number | null } };
          if (typeof b.web?.port === "number") {
            webPort = b.web.port;
            if (!stored.includes("web.port")) stored = [...stored, "web.port"];
          }
          if (typeof b.downloads?.port === "number") {
            downloadsPort = b.downloads.port;
            if (!stored.includes("downloads.port")) stored = [...stored, "downloads.port"];
          }
          version = "v3";
          const next = baseSettingsView({ version, stored });
          next.settings.web.port = webPort;
          next.settings.downloads.port = downloadsPort;
          return next;
        },
      },
    ]);

    renderLive("/admin");
    await screen.findByRole("heading", { name: "Administration" });
    expect(await screen.findByText("https://192.0.2.10:7443")).toBeInTheDocument();
    expect(screen.getByText("https://picket.home.arpa:8444")).toBeInTheDocument();

    const adminPortInput = await screen.findByLabelText("Administration port");
    const dlPortInput = screen.getByLabelText("Downloads port");

    // Colliding Core ports are rejected inline without issuing PUT /settings.
    fireEvent.change(adminPortInput, { target: { value: "8444" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(/Downloads port must differ from administration port/i)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "PUT" && c.path === "/settings")).toHaveLength(0);

    // Changing web.port and downloads.port shows reconnect URL, subscription notice, and reset-listeners guidance.
    fireEvent.change(adminPortInput, { target: { value: "9443" } });
    fireEvent.change(dlPortInput, { target: { value: "9444" } });
    expect(screen.getByText(/reset-listeners/i)).toBeInTheDocument();
    expect(screen.getByText(/Update subscriptions after restart/i)).toBeInTheDocument();
    expect(screen.getByText(/https:\/\/picket\.home\.arpa:9443/)).toBeInTheDocument();

    // 409 settings_changed conflict re-shows the lockout/reconnect warnings above "Save mine over it".
    version = "v2";
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    const conflictAlert = await screen.findByText("Settings changed elsewhere");
    const alertBox = conflictAlert.closest("[role=alert]") as HTMLElement;
    expect(within(alertBox).getByText(/reset-listeners/i)).toBeInTheDocument();
    expect(within(alertBox).getByText(/Update subscriptions after restart/i)).toBeInTheDocument();

    // Overwrite succeeds and keeps the post-save reconnect URL visible.
    fireEvent.click(within(alertBox).getByRole("button", { name: "Save mine over it" }));
    expect(await screen.findByText(/restart Core to apply port changes/i)).toBeInTheDocument();
    expect(screen.getByText(/New console address after restart/i)).toBeInTheDocument();
    expect(webPort).toBe(9443);
    expect(downloadsPort).toBe(9444);
  });

  it("saves shared short/long retention, validates metrics port only when enabled, and finds settings via Finder", async () => {
    let shortTerm = "3d";
    let longTerm = "60d";
    let metricsEnabled = false;
    let metricsPort = 9464;
    let stored: string[] = [];

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => {
          const v = baseSettingsView({ stored });
          v.settings.retention.short_term = shortTerm;
          v.settings.retention.long_term = longTerm;
          v.settings.metrics.enabled = metricsEnabled;
          v.settings.metrics.port = metricsPort;
          return v;
        },
      },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          const b = c.body as {
            retention?: { short_term?: string | null; long_term?: string | null };
            metrics?: { enabled?: boolean | null; port?: number | null };
          };
          if (b.retention?.short_term) {
            shortTerm = b.retention.short_term;
            if (!stored.includes("retention.short_term")) stored = [...stored, "retention.short_term"];
          }
          if (b.retention?.long_term) {
            longTerm = b.retention.long_term;
            if (!stored.includes("retention.long_term")) stored = [...stored, "retention.long_term"];
          }
          if (typeof b.metrics?.enabled === "boolean") metricsEnabled = b.metrics.enabled;
          if (typeof b.metrics?.port === "number") metricsPort = b.metrics.port;
          const v = baseSettingsView({ stored });
          v.settings.retention.short_term = shortTerm;
          v.settings.retention.long_term = longTerm;
          v.settings.metrics.enabled = metricsEnabled;
          v.settings.metrics.port = metricsPort;
          return v;
        },
      },
    ]);

    renderLive("/settings");
    await screen.findByRole("heading", { name: "Settings" });
    const shortInput = await screen.findByLabelText("Short-term storage");
    const longInput = screen.getByLabelText("Long-term storage");
    expect((shortInput as HTMLInputElement).value).toBe("3d");
    expect((longInput as HTMLInputElement).value).toBe("60d");

    // Metrics disabled: port 8443 (same as web.port) is accepted without error.
    const metricsPortInput = screen.getByLabelText("Metrics port");
    fireEvent.change(shortInput, { target: { value: "48h" } });
    fireEvent.change(longInput, { target: { value: "90d" } });
    fireEvent.change(metricsPortInput, { target: { value: "8443" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(shortTerm).toBe("48h");
    expect(longTerm).toBe("90d");
    expect(metricsPort).toBe(8443);

    // Enabling metrics while port collides with web.port (8443) is rejected inline.
    fireEvent.click(screen.getByRole("switch", { name: "Enable metrics endpoint" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(/Metrics port must differ from the administration port/i)).toBeInTheDocument();

    // Setting a distinct port passes.
    fireEvent.change(metricsPortInput, { target: { value: "19464" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(/restart Core to apply metrics changes/i)).toBeInTheDocument();
    expect(metricsEnabled).toBe(true);
    expect(metricsPort).toBe(19464);

    // Finder searches individual settings and navigates to LAN CA.
    fireEvent.click(screen.getByRole("button", { name: /Search/i }));
    const searchInput = await screen.findByLabelText("Search everywhere");
    fireEvent.change(searchInput, { target: { value: "Permitted zones" } });
    fireEvent.click(await screen.findByText("Permitted zones & root rotation"));
    expect(await screen.findByRole("heading", { name: "LAN CA" })).toBeInTheDocument();
  });

  it("derives LAN CA downloads from Core, rejects empty zones without hostnames, and performs same-zone rotation via POST /lanca/rotate", async () => {
    let rootFp = "SHA256:rootfp1";
    const api = mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity({ lanca_fingerprint: rootFp }) },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => {
          const v = baseSettingsView();
          v.lanca.fingerprint = rootFp;
          v.settings.web.names = [];
          v.settings.edge_dns.name = "";
          return v;
        },
      },
      {
        method: "POST",
        path: "/lanca/rotate",
        body: (c: Call) => {
          const b = c.body as { rotate_from: string; zones?: string[] };
          expect(b.rotate_from).toBe("SHA256:rootfp1");
          expect(b.zones).toBeUndefined();
          rootFp = "SHA256:rootfp2";
          const v = baseSettingsView({ version: "v2" });
          v.lanca.fingerprint = rootFp;
          v.settings.web.names = [];
          v.settings.edge_dns.name = "";
          return v;
        },
      },
    ]);

    renderLive("/ca");
    await screen.findByRole("heading", { name: "LAN CA" });

    // Downloads derive strictly from Core's identity.services.root and downloads_http, while
    // Download PEM uses the locally available PEM so it keeps working even right after rotation.
    const crtLink = await screen.findByRole("link", { name: "Download CRT" });
    expect(crtLink.getAttribute("href")).toBe("https://192.0.2.10:8444/lanca/ca.crt");
    expect(screen.getByRole("button", { name: "Download PEM" })).toBeInTheDocument();
    expect(screen.getByText("DOH: Current root")).toBeInTheDocument();
    expect(screen.getByText("DOT: Previous root")).toBeInTheDocument();

    // Empty zones are rejected even when web.names and edge_dns.name are empty.
    const zonesInput = screen.getByLabelText("Permitted zones");
    fireEvent.change(zonesInput, { target: { value: "   " } });
    expect(await screen.findByText(/Enter at least one permitted zone/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Review zone rotation|Rotate root/i })).toBeDisabled();

    // Restore zones and perform same-zone rotation (two-step confirm -> POST /lanca/rotate without zones).
    fireEvent.change(zonesInput, { target: { value: "home.arpa" } });
    fireEvent.click(screen.getByRole("button", { name: "Rotate root" }));
    fireEvent.click(await screen.findByRole("button", { name: "Replace root" }));
    expect(await screen.findByText(/LAN CA root rotated/i)).toBeInTheDocument();
    expect(await screen.findByText("SHA256:rootfp2")).toBeInTheDocument();
    // Replacement PEM remains directly downloadable without needing a fresh HTTPS connection.
    expect(screen.getByRole("button", { name: "Download PEM" })).toHaveClass("primary");
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/lanca/rotate")).toHaveLength(1);
  });

  it("allows single-label and zone-change rotation on default installs where edge_dns.name is not stored, and opens a secret named 'new' without colliding with /new/secrets", async () => {
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => {
          // Default Core state: edge_dns.name is effective "dns.home.arpa" but NOT in stored,
          // and web.names is empty -> Core's follow_zones moves edge_dns.name with the zone.
          const v = baseSettingsView({ stored: [] });
          v.settings.web.names = [];
          v.settings.edge_dns.name = "dns.home.arpa";
          return v;
        },
      },
      {
        method: "GET",
        path: "/secrets",
        pure: true,
        body: {
          items: [
            {
              name: "new",
              display_name: "Secret literally named new",
              source: "local",
              writable: true,
              has_value: true,
              revision: "rev-new-1",
              updated_at: "2026-12-10T00:00:00Z",
              edges: [],
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/references",
        pure: true,
        body: { kind: "secret", id: "new", complete: true, used_by: [], uses: [] },
      },
      { method: "GET", path: "/unifi/controllers", pure: true, body: [] },
    ]);

    const { unmount } = renderLive("/ca");
    const zonesInput = await screen.findByLabelText("Permitted zones");
    // Changing home.arpa -> single-label zone "lan" must be allowed when edge_dns.name is not stored.
    fireEvent.change(zonesInput, { target: { value: "lan" } });
    expect(screen.queryByText(/Keep a permitted zone for dns\.home\.arpa/i)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Review zone rotation" })).toBeEnabled();
    unmount();

    // /secrets/new opens the existing secret named "new" rather than the create form.
    renderLive("/secrets/new");
    expect(await screen.findByText("Secret literally named new", { selector: "strong" })).toBeInTheDocument();
    expect(screen.queryByText("New secret", { selector: "strong" })).not.toBeInTheDocument();
  });

  it("preserves refresh_s/max_age_s, sends revision guard, and rejects blank SHA-256 pin on UniFi controller saves", async () => {
    const savedCalls: { revision: string | null; body: Record<string, unknown> }[] = [];
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/settings", pure: true, body: () => baseSettingsView() },
      {
        method: "GET",
        path: "/edges",
        pure: true,
        body: { items: [{ id: "e-1", name: "Home gateway", status: { online: true } }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/edges/e-1/status",
        pure: true,
        body: { edge: "e-1", name: "Home gateway", online: true, last_seen: "2026-12-18T12:00:00Z", conditions: [] },
      },
      {
        method: "GET",
        path: "/edges/e-1/resolved",
        pure: true,
        body: {
          stored: { id: "e-1", name: "Home gateway", key: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" },
          effective: { id: "e-1", name: "Home gateway", key: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", auto_update: true, firewall: { ack_wait_ms: 20 } },
          inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
          revision: "e-rev-1",
        },
      },
      { method: "GET", path: "/unifi/status", pure: true, body: { edges: [] } },
      { method: "GET", path: "/unifi/network-policies", pure: true, body: [] },
      { method: "GET", path: "/unifi/writes", pure: true, body: [] },
      { method: "GET", path: "/unifi/devices", pure: true, body: [] },
      { method: "GET", path: "/edges/pending", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/secrets",
        pure: true,
        body: {
          items: [
            { name: "unifi_key", display_name: "UniFi Key", source: "local", writable: true, has_value: true, revision: "r1", updated_at: "2026-12-10T00:00:00Z", edges: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/unifi/controllers",
        pure: true,
        body: [
          {
            edge: "e-1",
            url: "https://192.168.1.1",
            api_key_secret: "unifi_key",
            api_key_set: true,
            generation: "gen-1",
            trust_store: null,
            pin_sha256: null,
            refresh_s: 120,
            max_age_s: 900,
            updated_at: "2026-12-18T12:00:00Z",
          },
        ],
      },
      {
        method: "PUT",
        path: "/unifi/controllers/e-1",
        body: (c: Call) => {
          savedCalls.push({ revision: c.query.get("revision"), body: c.body as Record<string, unknown> });
          return {
            edge: "e-1",
            ...(c.body as Record<string, unknown>),
            api_key_set: true,
            generation: "gen-2",
            updated_at: "2026-12-19T06:00:00Z",
          };
        },
      },
      {
        method: "GET",
        path: "/references",
        pure: true,
        body: { kind: "edge", id: "e-1", complete: true, used_by: [], uses: [] },
      },
    ]);

    renderLive("/unifi/e-1/settings");
    const urlInput = await screen.findByDisplayValue("https://192.168.1.1");
    fireEvent.change(urlInput, { target: { value: "https://192.168.1.2" } });
    fireEvent.click(screen.getByRole("button", { name: "Save controller" }));
    expect(await screen.findByText("UniFi controller saved")).toBeInTheDocument();
    expect(savedCalls).toHaveLength(1);
    expect(savedCalls[0]?.revision).toBe("gen-1@2026-12-18T12:00:00Z");
    expect(savedCalls[0]?.body.refresh_s).toBe(120);
    expect(savedCalls[0]?.body.max_age_s).toBe(900);
  });

  it("shows live recovery history and handles backup download busy errors", async () => {
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      {
        method: "GET",
        path: "/instance/recovery",
        pure: true,
        body: {
          dataset: "ds-1",
          current: null,
          recent: [
            {
              id: "rec-1",
              phase: "completed",
              source: "cli",
              archive_bytes: 102400,
              received_at: "2026-12-18T10:00:00Z",
              updated_at: "2026-12-18T10:01:00Z",
              finished_at: "2026-12-18T10:01:00Z",
              previous_kept_until: "2026-12-25T10:01:00Z",
            },
          ],
        },
      },
      {
        method: "GET",
        path: "/instance/backup",
        refuses: true,
        body: () => reply(409, { error: { code: "busy", message: "backup in progress" } }),
      },
    ]);

    renderLive("/backup");
    await screen.findByRole("heading", { name: "Backup and recovery" });
    expect(await screen.findByText("ds-1")).toBeInTheDocument();
    expect(screen.getByText("completed")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Download backup" }));
    expect(await screen.findByText(/Another instance backup is already in progress/i)).toBeInTheDocument();
  });

  it("renames local secret display_name without rotating value, keeps external secrets read-only, and enforces delete protection", async () => {
    let displayName: string | null = "Initial Label";
    const api = mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      {
        method: "GET",
        path: "/secrets",
        pure: true,
        body: () => ({
          items: [
            {
              name: "shared_tok",
              display_name: displayName,
              source: "local",
              writable: true,
              has_value: true,
              revision: "rev-original-0001",
              updated_at: "2026-12-10T00:00:00Z",
              edges: [{ edge: "e-1", name: "Home gateway", online: true, state: "applied", applied_revision: "rev-original-0001", sent_revision: "rev-original-0001" }],
            },
            {
              name: "vault_key",
              display_name: "Vault UniFi Key",
              source: "vault",
              writable: false,
              has_value: true,
              revision: "vault-v1",
              updated_at: "2026-12-10T00:00:00Z",
              edges: [],
            },
          ],
          next_cursor: null,
        }),
      },
      {
        method: "PUT",
        path: "/secrets/shared_tok",
        body: (c: Call) => {
          const b = c.body as { value?: string; display_name?: string | null };
          expect(b.value).toBeUndefined();
          displayName = b.display_name ?? null;
          return { name: "shared_tok", display_name: displayName, has_value: true, revision: "rev-original-0001" };
        },
      },
      {
        method: "GET",
        path: "/references",
        pure: true,
        body: (c: Call) => ({
          kind: c.query.get("kind") ?? "secret",
          id: c.query.get("id") ?? "shared_tok",
          complete: true,
          used_by: [
            { kind: "edge", id: "e-1", name: "Home gateway", field: "unifi.api_key_secret", role: "credential", exists: true },
          ],
          uses: [],
        }),
      },
      { method: "GET", path: "/unifi/controllers", pure: true, body: [] },
    ]);

    renderLive("/secrets/shared_tok");
    expect(await screen.findByText("Initial Label", { selector: "strong" })).toBeInTheDocument();
    expect((await screen.findAllByText("Home gateway")).length).toBeGreaterThanOrEqual(2);
    // Delete is unavailable because GET /references reports it in use.
    expect(screen.getByRole("button", { name: /Delete secret/i })).toHaveAttribute("aria-disabled", "true");

    // Switch to Settings tab and rename display_name without touching value.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const labelInput = await screen.findByLabelText("Display name");
    fireEvent.change(labelInput, { target: { value: "Renamed Local Token" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Display name updated")).toBeInTheDocument();
    const putCalls = api.calls.filter((c) => c.method === "PUT" && c.path === "/secrets/shared_tok");
    expect(putCalls).toHaveLength(1);
    expect(putCalls[0]?.query.get("revision")).toBe("rev-original-0001");

    // Inspect external read-only secret: shows source-defined name and refuses edits/deletes.
    fireEvent.click(await screen.findByText("Vault UniFi Key"));
    expect(await screen.findByText(/External · vault/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Delete secret/i })).toHaveAttribute("aria-disabled", "true");
  });

  it("supports nested secret creation inside proxy form without losing parent draft, and shows live SQS queue status", async () => {
    const secrets: Array<{
      name: string;
      display_name: string | null;
      source: string;
      writable: boolean;
      has_value: boolean;
      revision: string;
      updated_at: string;
      edges: never[];
    }> = [
      {
        name: "existing_secret",
        display_name: "Existing Secret",
        source: "local",
        writable: true,
        has_value: true,
        revision: "r1",
        updated_at: "2026-12-10T00:00:00Z",
        edges: [],
      },
    ];
    const proxies: Record<string, unknown>[] = [];

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/secrets", pure: true, body: () => ({ items: secrets, next_cursor: null }) },
      {
        method: "PUT",
        path: /^\/secrets\/([^/]+)$/,
        body: (c: Call) => {
          const name = c.path.slice("/secrets/".length);
          const b = c.body as { display_name?: string | null };
          secrets.push({
            name,
            display_name: b.display_name ?? null,
            source: "local",
            writable: true,
            has_value: true,
            revision: "r-new",
            updated_at: "2026-12-19T00:00:00Z",
            edges: [],
          });
          return { name, display_name: b.display_name ?? null, has_value: true, revision: "r-new" };
        },
      },
      { method: "GET", path: "/trust-stores", pure: true, body: () => ({ items: [], next_cursor: null }) },
      { method: "GET", path: "/proxies", pure: true, body: () => ({ items: proxies, next_cursor: null }) },
      {
        method: "POST",
        path: "/proxies",
        status: 201,
        body: (c: Call) => {
          const p = c.body as Record<string, unknown>;
          proxies.push(p);
          return { entity: p, effects: { none: true } };
        },
      },
      {
        method: "GET",
        path: "/sqs-queues",
        pure: true,
        body: {
          items: [
            {
              id: "feed-q",
              name: "Partner events",
              queue_url: "https://sqs.eu-west-1.amazonaws.com/123456789012/lists",
              access_key_id: "AKIAIOSFODNN7EXAMPLE",
              secret_access_key: "${secret:existing_secret}",
              proxy: null,
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/sqs-queues/feed-q/status",
        pure: true,
        body: {
          queue: "feed-q",
          name: "Partner events",
          polled: true,
          subscribers: ["partner-feed"],
          received: 42,
          matched: 40,
          unmatched: 2,
          unreadable: 0,
          last_receive_at: "2026-12-19T05:00:00Z",
          last_message_at: "2026-12-19T04:55:00Z",
          alert: false,
        },
      },
      {
        method: "GET",
        path: "/references",
        pure: true,
        body: (c: Call) => ({
          kind: c.query.get("kind") ?? "sqs_queue",
          id: c.query.get("id") ?? "feed-q",
          complete: true,
          used_by: [],
          uses: [],
        }),
      },
    ]);

    // 1. Live SQS queue activity from GET /sqs-queues/feed-q/status.
    renderLive("/queues/feed-q");
    expect(await screen.findByText("Polling", { selector: "dd" })).toBeInTheDocument();
    expect(screen.getByText("42")).toBeInTheDocument();

    // 2. Navigate to /proxies/new, fill parent draft, open nested secret creation, verify draft preserved!
    fireEvent.click(await screen.findByRole("link", { name: "Proxies" }));
    fireEvent.click(await screen.findByRole("button", { name: "New proxy" }));

    const nameInput = await screen.findByLabelText("Name");
    const addrInput = screen.getByLabelText("IP address and port");
    fireEvent.change(nameInput, { target: { value: "Egress Proxy" } });
    fireEvent.change(addrInput, { target: { value: "192.0.2.10:3128" } });

    const chooseOption = async (comboboxName: string, optionName: string) => {
      const trigger = screen.getByRole("combobox", { name: comboboxName });
      fireEvent.pointerDown(trigger);
      fireEvent.mouseDown(trigger);
      fireEvent.click(trigger);
      const opt = await screen.findByRole("option", { name: optionName });
      fireEvent.pointerMove(opt);
      fireEvent.mouseEnter(opt);
      fireEvent.pointerDown(opt);
      fireEvent.mouseDown(opt);
      fireEvent.pointerUp(opt);
      fireEvent.mouseUp(opt);
      fireEvent.click(opt);
    };
    // Switch authentication to plain username + secret password, then create a nested secret.
    await chooseOption("Authentication", "Username and secret password");
    fireEvent.change(await screen.findByLabelText("Username"), { target: { value: "picket" } });

    await chooseOption("Password secret", "+ Create secret");

    const dialog = await screen.findByRole("dialog", { name: "Create secret" });
    fireEvent.change(within(dialog).getByLabelText("Display name"), { target: { value: "Proxy Pass" } });
    fireEvent.change(within(dialog).getByLabelText("Secret value"), { target: { value: "s3cr3t!" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create secret" }));

    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create secret" })).not.toBeInTheDocument());
    // Parent draft stayed intact!
    expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("Egress Proxy");
    expect(screen.getByLabelText<HTMLInputElement>("IP address and port").value).toBe("192.0.2.10:3128");

    fireEvent.click(screen.getByRole("button", { name: "Create proxy" }));
    expect(await screen.findByText("Proxy created")).toBeInTheDocument();
    expect(proxies).toHaveLength(1);
    expect(proxies[0]?.authentication).toEqual({
      username: "picket",
      password_secret: "${secret:proxy-pass}",
    });
    vi.restoreAllMocks();
  });
});
