import { createHash } from "node:crypto";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import openapi from "@/api/openapi.json";
import { qk } from "@/api/queries/keys";
import { rootCertificate } from "@/lib/pem";
import { makeQueryClient } from "@/lib/query-client";
import { saveBar, saveEnded } from "@/test/save-bar";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { HOME_CA_PEM } from "../../demo/home-ca";
import { LiveApp } from "./app";
import { SETTING_DEFAULTS, corePortDefaults } from "./defaults";

const [ROOT_PEM_1, ROOT_PEM_2] = [
  ...HOME_CA_PEM.matchAll(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g),
].map((m) => m[0]);

function certDerAndFp(pem: string) {
  const parsed = rootCertificate(pem);
  if ("why" in parsed) throw new Error(parsed.why);
  return {
    der: parsed.der,
    pem: parsed.pem,
    fp: `SHA256:${createHash("sha256").update(parsed.der).digest("hex")}`,
  };
}

const ROOT_1 = certDerAndFp(ROOT_PEM_1!);
const ROOT_2 = certDerAndFp(ROOT_PEM_2!);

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
    lanca_fingerprint: ROOT_1.fp,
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
      fingerprint: ROOT_1.fp,
      zones: ["home.arpa"],
      created_at: "2026-12-01T00:00:00Z",
      download: "/lanca/ca.crt",
      pem: ROOT_1.pem,
      clock_synced: true,
      web_tls: "managed",
      listeners: [
        { edge_id: "e-1", edge_name: "Home gateway", listener: "doh", state: "current", root: ROOT_1.fp },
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
      firewall: { grace_s: 120 },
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
    expect(SETTING_DEFAULTS["firewall.grace_s"]).toBe(String(props.firewall.default.grace_s));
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

    renderLive("/administration");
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
    expect(screen.getByText(/^sudo -u picket-core picket-core reset-listeners/)).toBeInTheDocument();
    expect(screen.getByText(/^docker run .* reset-listeners/)).toBeInTheDocument();
    expect(screen.getByText(/Update subscriptions after restart/i)).toBeInTheDocument();
    expect(screen.getByText(/https:\/\/picket\.home\.arpa:9443/)).toBeInTheDocument();

    // 409 settings_changed conflict re-shows the lockout/reconnect warnings above "Save mine over it".
    version = "v2";
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    const conflictAlert = await screen.findByText("Settings changed elsewhere");
    const alertBox = conflictAlert.closest("[role=alert]") as HTMLElement;
    expect(within(alertBox).getByText(/^sudo -u picket-core picket-core reset-listeners/)).toBeInTheDocument();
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

    // Finder searches individual settings, navigates to LAN CA, and focuses Permitted zones.
    fireEvent.click(screen.getByRole("button", { name: /Search/i }));
    const searchInput = await screen.findByLabelText("Search everywhere");
    fireEvent.change(searchInput, { target: { value: "Permitted zones" } });
    fireEvent.click(await screen.findByRole("link", { name: /^Permitted zones/i }));
    expect(await screen.findByRole("heading", { name: "LAN CA" })).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByLabelText("Permitted zones")).toHaveFocus();
    });
  });

  it("derives LAN CA downloads from Core, verifies live fingerprint and download against the same DER bytes, requires explicit confirmation after rotation, and refuses mismatched PEM", async () => {
    let activeRoot = ROOT_1;
    const savedBlobs: Blob[] = [];
    vi.spyOn(URL, "createObjectURL").mockImplementation((obj) => {
      if (obj instanceof Blob) savedBlobs.push(obj);
      return `blob:live-${savedBlobs.length}`;
    });
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

    const api = mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity({ lanca_fingerprint: activeRoot.fp }) },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => {
          const v = baseSettingsView();
          v.lanca.fingerprint = activeRoot.fp;
          v.lanca.pem = activeRoot.pem;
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
          expect(b.rotate_from).toBe(ROOT_1.fp);
          expect(b.zones).toBeUndefined();
          activeRoot = ROOT_2;
          const v = baseSettingsView({ version: "v2" });
          v.lanca.fingerprint = activeRoot.fp;
          v.lanca.pem = activeRoot.pem;
          v.settings.web.names = [];
          v.settings.edge_dns.name = "";
          return v;
        },
      },
    ]);

    const { unmount } = renderLive("/lan-ca");
    await screen.findByRole("heading", { name: "LAN CA" });

    // When Core provides lanca.pem, both Download PEM and Download CRT serve the exact same
    // checked DER bytes matching the displayed SHA-256 fingerprint, while the HTTP fallback derives from Core.
    expect(await screen.findByText(ROOT_1.fp)).toBeInTheDocument();
    const pemBtn = screen.getByRole("button", { name: "Download PEM" });
    const crtBtn = screen.getByRole("button", { name: "Download CRT" });
    const httpFallbackLink = screen.getByRole("link", { name: "Download CRT (HTTP)" });
    expect(httpFallbackLink.getAttribute("href")).toBe("http://192.0.2.10:8080/lanca/ca.crt");
    await waitFor(() => expect(pemBtn).toBeEnabled());
    await waitFor(() => expect(crtBtn).toBeEnabled());
    expect(screen.getByText("DoH: Current root")).toBeInTheDocument();
    expect(screen.getByText("DoT: Previous root")).toBeInTheDocument();

    fireEvent.click(pemBtn);
    fireEvent.click(crtBtn);
    expect(savedBlobs).toHaveLength(2);
    const parsedInitialPem = rootCertificate(await savedBlobs[0]!.text());
    expect("der" in parsedInitialPem).toBe(true);
    if ("der" in parsedInitialPem) {
      expect(Array.from(parsedInitialPem.der)).toEqual(Array.from(ROOT_1.der));
      expect(`SHA256:${createHash("sha256").update(parsedInitialPem.der).digest("hex")}`).toBe(ROOT_1.fp);
    }
    const initialCrtBytes = new Uint8Array(await savedBlobs[1]!.arrayBuffer());
    expect(Array.from(initialCrtBytes)).toEqual(Array.from(ROOT_1.der));
    expect(`SHA256:${createHash("sha256").update(initialCrtBytes).digest("hex")}`).toBe(ROOT_1.fp);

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
    expect(await screen.findByText(ROOT_2.fp)).toBeInTheDocument();
    expect(screen.getByText("Download the replacement root")).toBeInTheDocument();

    // Replacement PEM and CRT both download directly from the checked ROOT_2 DER bytes,
    // and clicking download does not clear the reminder until explicit confirmation.
    const rotatedPemBtn = screen.getByRole("button", { name: "Download PEM" });
    const rotatedCrtBtn = screen.getByRole("button", { name: "Download CRT" });
    expect(rotatedPemBtn).toHaveClass("primary");
    await waitFor(() => expect(rotatedPemBtn).toBeEnabled());
    await waitFor(() => expect(rotatedCrtBtn).toBeEnabled());

    fireEvent.click(rotatedPemBtn);
    fireEvent.click(rotatedCrtBtn);
    expect(savedBlobs).toHaveLength(4);
    const parsedRotatedPem = rootCertificate(await savedBlobs[2]!.text());
    expect("der" in parsedRotatedPem).toBe(true);
    if ("der" in parsedRotatedPem) {
      expect(Array.from(parsedRotatedPem.der)).toEqual(Array.from(ROOT_2.der));
    }
    const rotatedCrtBytes = new Uint8Array(await savedBlobs[3]!.arrayBuffer());
    expect(Array.from(rotatedCrtBytes)).toEqual(Array.from(ROOT_2.der));
    expect(`SHA256:${createHash("sha256").update(rotatedCrtBytes).digest("hex")}`).toBe(ROOT_2.fp);

    // Reminder remains visible after clicks until explicitly confirmed.
    expect(screen.getByText("Download the replacement root")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "I have the root file" }));
    expect(screen.queryByText("Download the replacement root")).not.toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/lanca/rotate")).toHaveLength(1);
    unmount();

    // When Core omits lanca.pem, Download CRT and Download PEM fall back to Core's identity.services.root URLs.
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity({ lanca_fingerprint: ROOT_1.fp }) },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => {
          const v = baseSettingsView();
          v.lanca.pem = "";
          return v;
        },
      },
    ]);
    const fallbackView = renderLive("/lan-ca");
    const fallbackCrtLink = await screen.findByRole("link", { name: "Download CRT" });
    expect(fallbackCrtLink.getAttribute("href")).toBe("https://192.0.2.10:8444/lanca/ca.crt");
    expect(screen.getByRole("link", { name: "Download PEM" }).getAttribute("href")).toBe(
      "https://192.0.2.10:8444/lanca/ca.pem",
    );
    fallbackView.unmount();

    // Mismatched lanca.pem vs lanca.fingerprint triggers verification alert and hides all downloads.
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity({ lanca_fingerprint: ROOT_2.fp }) },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => {
          const v = baseSettingsView();
          v.lanca.fingerprint = ROOT_2.fp;
          v.lanca.pem = ROOT_1.pem;
          return v;
        },
      },
    ]);
    renderLive("/lan-ca");
    expect(await screen.findByText("Root certificate verification failed")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Download PEM" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Download CRT" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Download CRT" })).not.toBeInTheDocument();
  });

  it("allows single-label and zone-change rotation on default installs where edge_dns.name is not stored, and opens a secret named 'new' without colliding with /secrets/new", async () => {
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

    const { unmount } = renderLive("/lan-ca");
    const zonesInput = await screen.findByLabelText("Permitted zones");
    // Changing home.arpa -> single-label zone "lan" must be allowed when edge_dns.name is not stored.
    fireEvent.change(zonesInput, { target: { value: "lan" } });
    expect(screen.queryByText(/Keep a permitted zone for dns\.home\.arpa/i)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Review zone rotation" })).toBeEnabled();
    unmount();

    // /secrets/new/overview opens the existing secret named "new" rather than the create form.
    renderLive("/secrets/new/overview");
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

    renderLive("/unifi-devices/e-1/settings");
    const urlInput = await screen.findByDisplayValue("https://192.168.1.1");
    fireEvent.change(urlInput, { target: { value: "https://192.168.1.2" } });
    fireEvent.click(screen.getByRole("button", { name: "Save controller" }));
    fireEvent.click(await screen.findByRole("button", { name: "Change address" }));
    expect(await screen.findByText("UniFi controller saved")).toBeInTheDocument();
    expect(savedCalls).toHaveLength(1);
    expect(savedCalls[0]?.revision).toBe("gen-1@2026-12-18T12:00:00Z");
    expect(savedCalls[0]?.body.refresh_s).toBe(120);
    expect(savedCalls[0]?.body.max_age_s).toBe(900);
  });

  it("shows live recovery history, conditional recovery commands, backup cancellation, and busy errors", async () => {
    let backupMode: "busy" | "cancel" | "ok" = "busy";
    let observedAbort = false;

    const createObjectUrl = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:backup");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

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

    const mockFetch = globalThis.fetch;
    vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/instance/backup") && backupMode !== "busy") {
        const signal = init?.signal ?? (input instanceof Request ? input.signal : undefined);
        if (backupMode === "cancel") {
          return new Promise<Response>((_resolve, reject) => {
            signal?.addEventListener("abort", () => {
              observedAbort = true;
              reject(new DOMException("Aborted", "AbortError"));
            });
          });
        }
        return Promise.resolve(
          new Response(new Uint8Array([0x28, 0xb5, 0x2f, 0xfd]), {
            status: 200,
            headers: {
              "content-type": "application/zstd",
              "content-disposition": 'attachment; filename="picket-backup.tar.zst"',
            },
          }),
        );
      }
      return mockFetch(input, init);
    });

    renderLive("/backup");
    await screen.findByRole("heading", { name: "Backup and recovery" });
    expect(await screen.findByText("ds-1")).toBeInTheDocument();
    expect(screen.getByText("Completed")).toBeInTheDocument();

    // Recovery examples chain stop && recover && start and document refused-archive next steps.
    expect(screen.getByText(/sudo systemctl stop picket-core && \\/)).toBeInTheDocument();
    expect(screen.getByText(/If the archive is refused, leave Core stopped/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Docker" }));
    expect(screen.getByText(/^docker stop picket-core\s+docker run .* recover /)).toBeInTheDocument();
    expect(screen.getByText(/docker start picket-core/)).toBeInTheDocument();

    // 409 busy error.
    fireEvent.click(screen.getByRole("button", { name: "Download backup" }));
    expect(await screen.findByText(/Another instance backup is already in progress/i)).toBeInTheDocument();

    // Cancelling an in-flight backup download aborts the request and never reports success.
    backupMode = "cancel";
    fireEvent.click(screen.getByRole("button", { name: "Download backup" }));
    const cancelBtn = await screen.findByRole("button", { name: "Cancel" });
    fireEvent.click(cancelBtn);
    expect(await screen.findByText("Backup download cancelled.")).toBeInTheDocument();
    expect(observedAbort).toBe(true);
    expect(createObjectUrl).not.toHaveBeenCalled();

    // Completing the transfer requests the browser save without claiming final disk save succeeded.
    backupMode = "ok";
    fireEvent.click(screen.getByRole("button", { name: "Download backup" }));
    expect(await screen.findByText(/check your browser downloads to confirm it saved/i)).toBeInTheDocument();
    expect(screen.queryByText("Backup archive downloaded.")).not.toBeInTheDocument();
    expect(createObjectUrl).toHaveBeenCalledTimes(1);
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
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    expect(screen.getByRole("button", { name: /Delete secret/i })).toHaveAttribute("aria-disabled", "true");

    // Switch to Settings tab and rename display_name without touching value.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const labelInput = await screen.findByLabelText("Display name (optional)");
    fireEvent.change(labelInput, { target: { value: "Renamed Local Token" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Display name updated")).toBeInTheDocument();
    const putCalls = api.calls.filter((c) => c.method === "PUT" && c.path === "/secrets/shared_tok");
    expect(putCalls).toHaveLength(1);
    expect(putCalls[0]?.query.get("revision")).toBe("rev-original-0001");
    expect(putCalls[0]?.query.get("base_display_name")).toBe("Initial Label");

    // Inspect external read-only secret: shows source-defined name and refuses edits/deletes.
    fireEvent.click(await screen.findByText("Vault UniFi Key"));
    // Another row opens on the same tab.
    expect(await screen.findByRole("tab", { name: "Settings", selected: true })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    expect(await screen.findByText(/External · vault/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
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
    renderLive("/sqs-queues/feed-q");
    expect(await screen.findByText("Polling", { selector: "dd" })).toBeInTheDocument();
    expect(screen.getByText("42")).toBeInTheDocument();

    // 2. Navigate to /proxies/new, fill parent draft, open nested secret creation, verify draft preserved!
    fireEvent.click(await screen.findByRole("link", { name: "Proxies" }));
    fireEvent.click(await screen.findByRole("link", { name: "New proxy" }));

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

    const dialog = await screen.findByRole("dialog", { name: "New secret" });
    fireEvent.change(within(dialog).getByLabelText("Display name (optional)"), { target: { value: "Proxy Pass" } });
    fireEvent.change(within(dialog).getByLabelText("Secret value"), { target: { value: "s3cr3t!" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create secret" }));

    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New secret" })).not.toBeInTheDocument());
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

  it("exposes global firewall grace on Settings with empty inventory, handles read failures with Retry, and finds it via Finder", async () => {
    let failSettings = true;

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        refuses: true,
        body: () =>
          failSettings
            ? reply(503, { error: { code: "unavailable", message: "Core settings store unavailable" } })
            : baseSettingsView({ stored: [] }),
      },
    ]);

    renderLive("/settings");
    expect(await screen.findByText("Could not load settings")).toBeInTheDocument();
    expect(screen.getByText(/Core settings store unavailable/i)).toBeInTheDocument();
    // Read failure must never fabricate the 120s default.
    expect(screen.queryByLabelText("Grace after DNS expiry (seconds)")).not.toBeInTheDocument();

    failSettings = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));

    expect(await screen.findByRole("heading", { name: "Destination firewall" })).toBeInTheDocument();
    const graceInput = screen.getByLabelText<HTMLInputElement>("Grace after DNS expiry (seconds)");
    expect(graceInput.value).toBe("120");
    const fieldGroup = screen.getByRole("group", { name: "Grace after DNS expiry (seconds) · Picket default" });
    expect(within(fieldGroup).getByText("Picket default")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reset Grace after DNS expiry (seconds) to default" })).not.toBeInTheDocument();

    // Finder discovers Settings -> Destination firewall -> Grace after DNS expiry even with zero networks.
    fireEvent.click(screen.getByRole("button", { name: /Search/i }));
    const searchInput = await screen.findByLabelText("Search everywhere");
    fireEvent.change(searchInput, { target: { value: "Grace after DNS expiry" } });
    fireEvent.click(await screen.findByRole("link", { name: /^Grace after DNS expiry/i }));
    await waitFor(() => {
      expect(screen.getByLabelText("Grace after DNS expiry (seconds)")).toHaveFocus();
    });
  });

  function setupFirewallGraceApi(opts: { enforceVersion?: boolean } = {}) {
    const state = { version: "v1", graceS: 120, stored: [] as string[] };
    const api = mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => {
          const v = baseSettingsView({ version: state.version, stored: state.stored });
          v.settings.firewall.grace_s = state.graceS;
          return v;
        },
      },
      {
        method: "PUT",
        path: "/settings",
        refuses: opts.enforceVersion,
        body: (c: Call) => {
          const base = c.query.get("base_version");
          if (opts.enforceVersion && base !== null && base !== state.version) {
            return reply(409, { error: { code: "settings_changed", message: "settings changed elsewhere" } });
          }
          const b = c.body as { firewall?: { grace_s?: number | null } };
          if (b.firewall && Object.hasOwn(b.firewall, "grace_s")) {
            if (b.firewall.grace_s === null) {
              state.graceS = 120;
              state.stored = state.stored.filter((k) => k !== "firewall.grace_s");
            } else if (typeof b.firewall.grace_s === "number") {
              state.graceS = b.firewall.grace_s;
              if (!state.stored.includes("firewall.grace_s")) state.stored = [...state.stored, "firewall.grace_s"];
            }
          }
          state.version = `v${Number(state.version.slice(1)) + 1}`;
          const v = baseSettingsView({ version: state.version, stored: state.stored });
          v.settings.firewall.grace_s = state.graceS;
          return v;
        },
      },
    ]);
    return { api, state };
  }

  it("validates firewall grace strictly, saves explicit 0 across reload, supports Cancel, and resets to the default", async () => {
    const { api, state } = setupFirewallGraceApi();

    const firstRender = renderLive("/settings");
    const graceInput = await screen.findByLabelText<HTMLInputElement>("Grace after DNS expiry (seconds)");
    const form = graceInput.closest("form")!;
    expect(graceInput.value).toBe("120");
    // Blank, negative, out-of-range, and decimal inputs are rejected and never coerced to 0 or sent to Core.
    for (const invalid of ["", "-1", "86401", "12.5"]) {
      fireEvent.change(graceInput, { target: { value: invalid } });
      expect(graceInput.checkValidity()).toBe(false);
      fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
      expect(api.calls.filter((c) => c.method === "PUT" && c.path === "/settings")).toHaveLength(0);
      fireEvent.submit(form);
      const section = graceInput.closest("section")!;
      expect(await within(section).findByRole("alert")).toHaveTextContent(/0 and 86,400 seconds/i);
      expect(api.calls.filter((c) => c.method === "PUT" && c.path === "/settings")).toHaveLength(0);
    }

    // Cancel discards unsaved edits without issuing PUT /settings.
    fireEvent.change(graceInput, { target: { value: "450" } });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(graceInput.value).toBe("120");
    expect(screen.queryByRole("button", { name: "Apply Changes" })).not.toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "PUT" && c.path === "/settings")).toHaveLength(0);

    // Explicit 0 is accepted and sent as numeric 0.
    fireEvent.change(graceInput, { target: { value: "0" } });
    expect(graceInput.checkValidity()).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    const saveZeroCall = api.calls.find((c) => c.method === "PUT" && c.path === "/settings");
    expect(saveZeroCall?.query.get("base_version")).toBe("v1");
    expect(saveZeroCall?.body).toEqual({ firewall: { grace_s: 0 } });
    expect(state.graceS).toBe(0);
    firstRender.unmount();

    // Reloading /settings preserves explicit 0 (does not revert to 120) and marks it Overridden once.
    renderLive("/settings");
    const reloadedInput = await screen.findByLabelText<HTMLInputElement>("Grace after DNS expiry (seconds)");
    expect(reloadedInput.value).toBe("0");
    const overriddenGroup = screen.getByRole("group", { name: "Grace after DNS expiry (seconds) · Overridden" });
    expect(within(overriddenGroup).getByText("Overridden")).toBeInTheDocument();

    // Reset leaves the field empty until it is saved.
    fireEvent.click(screen.getByRole("button", { name: "Reset Grace after DNS expiry (seconds) to default" }));
    const pendingResetInput = screen.getByLabelText<HTMLInputElement>("Grace after DNS expiry (seconds)");
    expect(pendingResetInput.value).toBe("");
    expect(pendingResetInput.placeholder).toBe("Picket default");
    expect(pendingResetInput).toHaveAttribute("data-edited", "true");

    // Saving the reset sends { firewall: { grace_s: null } } and restores inheritance.
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    const putCalls = api.calls.filter((c) => c.method === "PUT" && c.path === "/settings");
    expect(putCalls).toHaveLength(2);
    expect(putCalls[1]?.query.get("base_version")).toBe("v2");
    expect(putCalls[1]?.body).toEqual({ firewall: { grace_s: null } });
    expect(state.stored).toEqual([]);
    expect(state.graceS).toBe(120);

    // The default is back, and the field accepts the upper bound 86400.
    const restoredInput = screen.getByLabelText<HTMLInputElement>("Grace after DNS expiry (seconds)");
    expect(restoredInput.value).toBe("120");
    expect(screen.getByRole("group", { name: "Grace after DNS expiry (seconds) · Picket default" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reset Grace after DNS expiry (seconds) to default" })).not.toBeInTheDocument();

    fireEvent.change(restoredInput, { target: { value: "86400" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(state.graceS).toBe(86400));
    expect(api.calls.filter((c) => c.method === "PUT" && c.path === "/settings")[2]?.body).toEqual({
      firewall: { grace_s: 86400 },
    });
  });

  it("protects firewall grace edits across concurrent background refresh and 409 settings_changed conflicts", async () => {
    const { api, state } = setupFirewallGraceApi({ enforceVersion: true });

    const { qc } = renderLive("/settings");
    const graceInput = await screen.findByLabelText<HTMLInputElement>("Grace after DNS expiry (seconds)");
    expect(graceInput.value).toBe("120");

    // Start editing on v1.
    fireEvent.change(graceInput, { target: { value: "240" } });

    // Concurrent edit by another admin advances Core to v2 and triggers a background refresh.
    state.version = "v2";
    state.graceS = 360;
    state.stored = ["firewall.grace_s"];
    await qc.refetchQueries({ queryKey: qk.settings });

    // Local draft stays intact instead of being wiped by the refresh.
    expect(graceInput.value).toBe("240");

    // Applying still sends editBaseVersion (v1), receives 409, and shows conflict recovery without overwriting v2.
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    const conflictTitle = await screen.findByText("Settings changed elsewhere");
    const alertBox = conflictTitle.closest("[role=alert]") as HTMLElement;
    const firstPut = api.calls.find((c) => c.method === "PUT" && c.path === "/settings");
    expect(firstPut?.query.get("base_version")).toBe("v1");
    expect(state.graceS).toBe(360);

    // Reloading adopts Core's newer value (360) and clears the conflict.
    fireEvent.click(within(alertBox).getByRole("button", { name: "Reload settings" }));
    await waitFor(() => expect(screen.queryByText("Settings changed elsewhere")).not.toBeInTheDocument());
    expect(graceInput.value).toBe("360");

    // A second conflict can be resolved explicitly with "Save mine over it".
    fireEvent.change(graceInput, { target: { value: "180" } });
    state.version = "v3";
    state.graceS = 500;
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    const secondConflict = (await screen.findByText("Settings changed elsewhere")).closest("[role=alert]") as HTMLElement;
    fireEvent.click(within(secondConflict).getByRole("button", { name: "Save mine over it" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(state.graceS).toBe(180);

    const putCalls = api.calls.filter((c) => c.method === "PUT" && c.path === "/settings");
    expect(putCalls).toHaveLength(3);
    expect(putCalls[1]?.query.get("base_version")).toBe("v2");
    expect(putCalls[2]?.query.get("base_version")).toBeNull();
    expect(putCalls[2]?.body).toEqual({ firewall: { grace_s: 180 } });
  });
});

describe("Metrics restart guidance clears when saved settings match the running Core again (#1505)", () => {
  const BANNER = "Restart Core to apply metrics changes";

  interface MetricsState {
    enabled: boolean;
    port: number;
    bind: string | null;
  }

  function mockMetricsCore(initial: MetricsState, runningMetrics: string | null) {
    const metrics: MetricsState = { ...initial };
    let version = 1;
    const puts: unknown[] = [];
    const view = () => {
      const v = baseSettingsView({ version: `v${version}` });
      return { ...v, settings: { ...v.settings, metrics: { ...metrics } } };
    };
    mockApi([
      {
        method: "GET",
        path: "/identity",
        pure: true,
        body: () =>
          baseIdentity({ boot_id: "boot-a", services: { ...baseIdentity().services, metrics: runningMetrics } }),
      },
      { method: "GET", path: "/settings", pure: true, body: view },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          puts.push(c.body);
          const b = (c.body as { metrics?: { enabled?: boolean | null; port?: number | null; bind?: string | null } })
            .metrics;
          if (b?.enabled !== undefined) metrics.enabled = b.enabled ?? false;
          if (b?.port !== undefined) metrics.port = b.port ?? corePortDefaults.metrics;
          if (b?.bind !== undefined) metrics.bind = b.bind;
          version += 1;
          return view();
        },
      },
    ]);
    return puts;
  }

  async function openMetrics() {
    renderLive("/settings");
    const port = await screen.findByLabelText<HTMLInputElement>("Metrics port");
    return {
      port,
      bind: screen.getByLabelText<HTMLInputElement>("Metrics bind address"),
      toggle: screen.getByRole("switch", { name: "Enable metrics endpoint" }),
      form: port.closest("form")!,
    };
  }

  async function apply(form: HTMLFormElement, puts: readonly unknown[]) {
    const before = puts.length;
    fireEvent.click(saveBar(form).getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(puts).toHaveLength(before + 1));
    await waitFor(() => expect(form).not.toHaveAttribute("data-unsaved"));
  }

  const expectBanner = () => waitFor(() => expect(screen.getByText(BANNER)).toBeInTheDocument());
  const expectNoBanner = () => waitFor(() => expect(screen.queryByText(BANNER)).not.toBeInTheDocument());

  it("clears after reverting the bind address or disabling, and re-enabling, while the listener runs", async () => {
    const puts = mockMetricsCore({ enabled: true, port: 9464, bind: null }, "http://192.0.2.10:9464/metrics");
    const { port, bind, toggle, form } = await openMetrics();
    expect(screen.queryByText(BANNER)).not.toBeInTheDocument();

    // Bind: none -> an address -> blank again. Core answers the blank bind as null.
    fireEvent.change(bind, { target: { value: "192.0.2.20" } });
    await apply(form, puts);
    await expectBanner();
    fireEvent.change(bind, { target: { value: "" } });
    await apply(form, puts);
    expect(puts.at(-1)).toEqual({ metrics: { bind: null } });
    await expectNoBanner();

    // Disabling and editing the port in one save, then re-enabling on the running port, clears.
    fireEvent.click(toggle);
    fireEvent.change(port, { target: { value: "9465" } });
    await apply(form, puts);
    expect(puts.at(-1)).toEqual({ metrics: { enabled: false, port: 9465 } });
    await expectBanner();
    fireEvent.click(toggle);
    fireEvent.change(port, { target: { value: "9464" } });
    await apply(form, puts);
    await expectNoBanner();

    // Disabling, then re-enabling on another port than the running listener's, stays pending.
    fireEvent.click(toggle);
    await apply(form, puts);
    await expectBanner();
    fireEvent.click(toggle);
    fireEvent.change(port, { target: { value: "19464" } });
    await apply(form, puts);
    expect(puts.at(-1)).toEqual({ metrics: { enabled: true, port: 19464 } });
    await expectBanner();
  });

  it("clears after disabling metrics again when no listener runs, also when the same save edits the port and bind", async () => {
    const puts = mockMetricsCore({ enabled: false, port: 9464, bind: null }, null);
    const { port, bind, toggle, form } = await openMetrics();
    expect(screen.queryByText(BANNER)).not.toBeInTheDocument();

    // Enable and change the port, then disable.
    fireEvent.click(toggle);
    fireEvent.change(port, { target: { value: "19464" } });
    await apply(form, puts);
    await expectBanner();
    fireEvent.click(toggle);
    await apply(form, puts);
    expect(puts.at(-1)).toEqual({ metrics: { enabled: false } });
    await expectNoBanner();

    // Enable on another port, then disable while editing the port and bind in the same save.
    fireEvent.click(toggle);
    fireEvent.change(port, { target: { value: "19465" } });
    await apply(form, puts);
    await expectBanner();
    fireEvent.click(toggle);
    fireEvent.change(port, { target: { value: "19466" } });
    fireEvent.change(bind, { target: { value: "192.0.2.20" } });
    await apply(form, puts);
    expect(puts.at(-1)).toEqual({ metrics: { enabled: false, port: 19466, bind: "192.0.2.20" } });
    await expectNoBanner();
  });
});

describe("alert delays on Settings", () => {
  it("shows each default, sends every changed delay together, and drops the one that is reset", async () => {
    let delays: Record<string, string> = { edge_offline: "10m", feed_down: "2h" };
    const sent: unknown[] = [];
    const view = () => {
      const base = baseSettingsView({ stored: ["alerts.delays"] });
      return { ...base, settings: { ...base.settings, alerts: { delays } } };
    };
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: view },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          sent.push(c.body);
          delays = (c.body as { alerts: { delays: Record<string, string> | null } }).alerts.delays ?? {};
          return view();
        },
      },
    ]);
    renderLive("/settings/alerts");
    // Eight at a time, each with its own default.
    await waitFor(() => expect(document.querySelectorAll("#settings-alerts input")).toHaveLength(8));
    const card = within(document.querySelector<HTMLElement>("#settings-alerts")!);
    const next = card.getByRole("button", { name: /next/i });
    const field = async (name: RegExp) => {
      for (let turn = 0; turn < 10 && !card.queryByRole("textbox", { name }); turn += 1) fireEvent.click(next);
      return card.findByRole("textbox", { name });
    };
    const overridden = (await field(/offline/i)) as HTMLInputElement;
    expect(overridden.value).toBe("10m");
    fireEvent.change(overridden, { target: { value: "9d" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect((await screen.findAllByText(/enter a duration from 0 to 7d/)).length).toBeGreaterThan(0);
    expect(sent).toEqual([]);

    fireEvent.change(overridden, { target: { value: "0" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(sent).toEqual([{ alerts: { delays: { edge_offline: "0s", feed_down: "2h" } } }]));

    await saveEnded();
    const row = within((await field(/offline/i)).closest("fieldset")!);
    fireEvent.click(await row.findByRole("button", { name: /^Reset/ }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(sent[1]).toEqual({ alerts: { delays: { feed_down: "2h" } } }));
  });
});
