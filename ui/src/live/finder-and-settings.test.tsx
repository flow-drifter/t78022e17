import { readFileSync } from "node:fs";
import path from "node:path";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { qk } from "@/api/queries/keys";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import { buildFinderResults, LIVE_INDEXED_SETTINGS, type FinderData } from "./finder-index";
import { chooseFilter } from "./provider-test-helpers";

const T0 = "2026-12-19T05:00:00Z";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeSettings(overrides: {
  version?: string;
  stored?: string[];
  release_keys?: string[];
  tls?: "managed" | "file";
  crosscheckEnabled?: boolean;
  crosscheckGroup?: string | null;
  maxDownloadMib?: number;
} = {}) {
  return {
    version: overrides.version ?? "v1",
    stored: overrides.stored ?? [],
    read_only: [],
    release_keys: overrides.release_keys ?? ["RWSamplePublicKey0001"],
    lanca: {
      fingerprint: "SHA256:testlanca",
      zones: ["home.arpa"],
      created_at: T0,
      download: "/lanca/ca.crt",
      pem: "",
      clock_synced: true,
      web_tls: overrides.tls ?? "managed",
      listeners: [],
    },
    settings: {
      web: {
        port: 8443,
        tls: overrides.tls ?? "managed",
        names: ["picket.home.arpa"],
        addresses: [],
        bind: null,
        cert_file: overrides.tls === "file" ? "/etc/picket/cert.pem" : null,
        key_file: overrides.tls === "file" ? "/etc/picket/key.pem" : null,
        session_idle: "1h",
        session_lifetime: "12h",
      },
      downloads: { port: 8444, bind: null, http_port: null, public_url: null },
      edge_api: { port: 7443, bind: null },
      edge_dns: { name: "dns.home.arpa", port: 5335, dot_port: 853, doh_port: 9853 },
      lanca: { zones: ["home.arpa"] },
      retention: { short_term: "3d", long_term: "60d", raw_downloads_previous: 2 },
      feeds: { max_download_mib: overrides.maxDownloadMib ?? 256, max_per_provider: 50 },
      dnssec: { audit: { enabled: true }, group: "cloudflare", dedupe_window: "1d", max_per_minute: 120 },
      crosscheck: {
        enabled: overrides.crosscheckEnabled ?? false,
        group: overrides.crosscheckGroup ?? null,
        dedupe_window: "1d",
        max_per_minute: 60,
        negative: true,
        sinkhole: true,
      },
      resolver: "system",
      metrics: { enabled: false, port: 9464, bind: null },
      safety_checks: { security: ["warn-common"], privacy: [], mixed: [] },
    },
  };
}

function makeDeviceView(overrides: Record<string, unknown> = {}) {
  return {
    edge: "e1",
    generation: "g1",
    id: "ap-1",
    mac: "aa:bb:cc:dd:ee:01",
    name: "Hallway AP",
    model: "U6-Pro",
    type: "uap",
    is_gateway: false,
    connected: true,
    adoption: "adopted",
    ips: ["192.168.1.10"],
    profiles: [],
    allowed: [],
    effective: [],
    ...overrides,
  };
}

function makeClientView(overrides: Record<string, unknown> = {}) {
  return {
    edge: "e1",
    generation: "g1",
    id: "c-1",
    mac: "11:22:33:44:55:01",
    name: "Living room TV",
    hostname: "apple-tv-home",
    ips: ["192.168.1.50"],
    network_id: "lan",
    active: true,
    wired: false,
    groups: [],
    profiles: [],
    allowed: [],
    effective: [],
    ...overrides,
  };
}

it("offers Domain matching for the feeds whose format has it", () => {
  const feeds = (["adblock", "hosts", "plain", "suricata", "misp-warninglist"] as const).map((format) => ({
    id: `f-${format}`,
    name: `Feed ${format}`,
    format,
  }));
  const hit = buildFinderResults("domain matching", { feeds }).find((r) => r.setting?.field === "Domain matching");
  expect(hit?.setting?.targets?.map((t) => t.id)).toEqual(["f-adblock", "f-hosts", "f-plain"]);
});

it("finds Picket's own lists, but no setting of theirs", () => {
  const feeds = [{ id: "picket--allow", name: "Names Picket allows", format: "adblock" as const, picket: true }];
  expect(buildFinderResults("picket allows", { feeds })).toContainEqual(expect.objectContaining({ page: "feeds", id: "picket--allow" }));
  expect(buildFinderResults("strict hostnames", { feeds }).filter((r) => r.setting)).toEqual([]);
});

async function openFinder(query: string) {
  fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
  const input = await screen.findByLabelText("Search everywhere");
  fireEvent.change(input, { target: { value: query } });
  return input;
}

describe("live device inventory search (#1061)", () => {
  it("searches full client and UniFi inventories with overlapping names and authoritative identifiers", async () => {
    mockApi([
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e1",
              name: "Home gateway",
              gateway_id: "gw-home",
              status: { edge: "e1", online: true, last_seen: T0, conditions: [] },
            },
            {
              id: "e2",
              name: "Office gateway",
              gateway_id: "gw-office",
              status: { edge: "e2", online: true, last_seen: T0, conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/unifi/devices",
        body: [
          makeDeviceView({
            edge: "e1",
            id: "gw-home",
            mac: "aa:bb:cc:dd:ee:00",
            name: "UDM-Pro",
            model: "UDM-Pro",
            type: "udm",
            is_gateway: true,
            ips: ["192.168.1.1"],
          }),
          makeDeviceView({
            edge: "e2",
            id: "gw-office",
            mac: "aa:bb:cc:dd:ee:90",
            name: "UDM-SE",
            model: "UDM-SE",
            type: "udm",
            is_gateway: true,
            ips: ["192.168.1.1"],
          }),
          makeDeviceView({
            edge: "e1",
            id: "gw-standby",
            mac: "aa:bb:cc:dd:ee:09",
            name: "Standby UDM",
            model: "UDM-Pro",
            type: "udm",
            is_gateway: true,
            ips: ["192.168.1.2"],
          }),
          makeDeviceView({ edge: "e1", id: "ap-shared", mac: "aa:bb:cc:dd:ee:01", name: "Hallway AP", ips: ["192.168.1.10"] }),
          makeDeviceView({ edge: "e2", id: "ap-shared", mac: "aa:bb:cc:dd:ee:91", name: "Hallway AP", ips: ["192.168.1.10"] }),
          makeDeviceView({ edge: "e1", id: "ap-second", mac: "aa:bb:cc:dd:ee:02", name: "Hallway AP", ips: ["192.168.1.11"] }),
        ],
      },
      {
        method: "GET",
        path: "/unifi/clients",
        body: [
          makeClientView({ edge: "e1", id: "c-shared", mac: "11:22:33:44:55:01", name: "Living room TV", hostname: "apple-tv-home", ips: ["192.168.1.50"] }),
          makeClientView({ edge: "e2", id: "c-shared", mac: "11:22:33:44:55:02", name: "Living room TV", hostname: "apple-tv-office", ips: ["192.168.1.50"] }),
          makeClientView({ edge: "e1", id: "c-dup", mac: "11:22:33:44:55:03", name: "Living room TV", hostname: "tv-den", ips: ["192.168.1.51"] }),
        ],
      },
      {
        method: "GET",
        path: "/unifi/networks",
        body: [],
      },
      {
        method: "GET",
        path: "/devices",
        body: (c: Call) => {
          // Include the AP's MAC as an observed DNS requester to ensure Finder doesn't duplicate it as a client.
          const q = (c.query.get("q") ?? "").toLowerCase();
          const apSeen = {
            key: "aa:bb:cc:dd:ee:01",
            mac: "aa:bb:cc:dd:ee:01",
            macs: ["aa:bb:cc:dd:ee:01"],
            addresses: ["192.168.1.10"],
            edge: "e1",
            id: "ap-shared",
            queries: 12,
            blocked: 0,
            last_seen: T0,
          };
          const items = !q || apSeen.key.includes(q) || apSeen.addresses[0]!.includes(q) ? [apSeen] : [];
          return { items, next_cursor: null, total: items.length, complete: true };
        },
      },
      { method: "GET", path: "/unifi/status", body: { edges: [] } },
      { method: "GET", path: "/unifi/writes", body: [] },
      { method: "GET", path: "/temp-allows", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/allow-grants", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/overview");
    await screen.findByRole("heading", { name: "Overview", level: 1 });

    // Overlapping client names across gateways and on the same gateway all appear with distinct authoritative routes.
    const input = await openFinder("Living room TV");
    const popup = screen.getByRole("dialog");
    await waitFor(() => {
      expect(within(popup).getAllByText("Living room TV")).toHaveLength(3);
    });
    const clientLinks = within(popup)
      .getAllByRole("link")
      .filter((a) => a.getAttribute("href")?.startsWith("/client-devices/"));
    expect(clientLinks.map((a) => a.getAttribute("href")).toSorted()).toEqual([
      "/client-devices/c-dup",
      "/client-devices/c-shared",
      "/client-devices/c-shared",
    ]);
    // Same-gateway duplicate names are disambiguated by MAC; cross-gateway duplicates show the gateway name.
    expect(within(popup).getByText("Client · Home gateway · 11:22:33:44:55:01")).toBeInTheDocument();
    expect(within(popup).getByText("Client · Home gateway · 11:22:33:44:55:03")).toBeInTheDocument();
    expect(within(popup).getByText("Client · Office gateway")).toBeInTheDocument();

    // Exact authoritative MAC lookup prioritizes that client directly.
    fireEvent.change(input, { target: { value: "11:22:33:44:55:02" } });
    await waitFor(() => {
      const links = within(popup)
        .getAllByRole("link")
        .filter((a) => a.getAttribute("href")?.startsWith("/client-devices/"));
      expect(links.map((a) => a.getAttribute("href"))).toEqual(["/client-devices/c-shared"]);
    });

    // Overlapping UniFi AP names across gateways and on the same gateway keep distinct authoritative IDs.
    fireEvent.change(input, { target: { value: "Hallway AP" } });
    await waitFor(() => {
      expect(within(popup).getAllByText("Hallway AP")).toHaveLength(3);
    });
    const apLinks = within(popup)
      .getAllByRole("link")
      .filter((a) => a.getAttribute("href")?.startsWith("/unifi-devices/"));
    expect(apLinks.map((a) => a.getAttribute("href")).toSorted()).toEqual([
      "/unifi-devices/ap-second",
      "/unifi-devices/ap-shared",
      "/unifi-devices/ap-shared",
    ]);
    expect(within(popup).getByText("U6-Pro · Home gateway · aa:bb:cc:dd:ee:01")).toBeInTheDocument();
    expect(within(popup).getByText("U6-Pro · Home gateway · aa:bb:cc:dd:ee:02")).toBeInTheDocument();
    expect(within(popup).getByText("U6-Pro · Office gateway")).toBeInTheDocument();

    // Searching an AP's MAC matches only the UniFi device and never duplicates it as an observed client.
    fireEvent.change(input, { target: { value: "aa:bb:cc:dd:ee:01" } });
    await waitFor(() => {
      const links = within(popup)
        .getAllByRole("link")
        .filter((a) => !a.getAttribute("href")?.startsWith("/queries"));
      expect(links.map((a) => a.getAttribute("href"))).toEqual(["/unifi-devices/ap-shared"]);
    });

    // Searching a gateway by its authoritative controller gateway_id or MAC resolves to the gateway's edge route,
    // while a secondary is_gateway device stays addressable under dev:<edge>:<id>.
    fireEvent.change(input, { target: { value: "gw-home" } });
    await waitFor(() => {
      const links = within(popup)
        .getAllByRole("link")
        .filter((a) => !a.getAttribute("href")?.startsWith("/queries"));
      expect(links.map((a) => a.getAttribute("href"))).toEqual(["/unifi-devices/e1"]);
    });

    fireEvent.change(input, { target: { value: "Standby UDM" } });
    await waitFor(() => {
      const links = within(popup)
        .getAllByRole("link")
        .filter((a) => !a.getAttribute("href")?.startsWith("/queries"));
      expect(links.map((a) => a.getAttribute("href"))).toEqual(["/unifi-devices/gw-standby"]);
    });

    // Clicking a UniFi AP result navigates to its inspector.
    fireEvent.change(input, { target: { value: "ap-second" } });
    const apSecondLink = await within(popup).findByRole("link", { name: /Hallway AP/i });
    expect(apSecondLink).toHaveAttribute("href", "/unifi-devices/ap-second");
    fireEvent.click(apSecondLink);
    expect(await screen.findByText("aa:bb:cc:dd:ee:02")).toBeInTheDocument();
    expect(window.location.pathname).toBe("/unifi-devices/ap-second");
  });

  it("finds a client by its address, and looks for any other address on Queries", async () => {
    mockApi([
      { method: "GET", path: "/edges", body: { items: [{ id: "e1", name: "Home gateway" }], next_cursor: null } },
      { method: "GET", path: "/unifi/clients", body: [makeClientView({ edge: "e1", id: "c-tv", name: "Living room TV", ips: ["192.0.2.50"] })] },
      { method: "GET", path: "/unifi/devices", body: [] },
    ]);
    renderLive("/overview");
    await screen.findByRole("heading", { name: "Overview", level: 1 });
    await openFinder("192.0.2.50");
    const popup = screen.getByRole("dialog");
    expect(await within(popup).findByRole("link", { name: /Living room TV/ })).toHaveAttribute("href", "/client-devices/c-tv");
    fireEvent.change(screen.getByLabelText("Search everywhere"), { target: { value: "192.0.2.77" } });
    const search = await within(popup).findByRole("link", { name: /Search Queries for/ });
    expect(search).toHaveAttribute("href", "/queries?source_addr=192.0.2.77");
    expect(within(popup).getAllByRole("link")).toHaveLength(1);
  });
});

describe("live setting navigation, focus, collapsed sections, drafts, deep links, and Back (#1061)", () => {
  it("focuses the exact Settings field, preserves draft and focus across refreshes, handles repeated selection, crosscheck fallback, and Back", async () => {
    let settingsVersion = "v1";
    let maxDownloadMib = 256;

    mockApi([
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => makeSettings({ version: settingsVersion, maxDownloadMib }),
      },
      {
        method: "PUT",
        path: "/settings",
        body: () => {
          settingsVersion = "v3";
          return makeSettings({ version: settingsVersion, maxDownloadMib });
        },
      },
      {
        method: "GET",
        path: "/upstream-groups",
        body: { items: [{ id: "cloudflare", name: "Cloudflare" }, { id: "quad9", name: "Quad9" }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/upstreams",
        body: { items: [], next_cursor: null },
      },
      {
        method: "GET",
        path: "/proxies",
        body: { items: [], next_cursor: null },
      },
      {
        method: "GET",
        path: "/profiles",
        body: { items: [], next_cursor: null },
      },
      {
        method: "GET",
        path: "/forward-zones",
        body: { items: [], next_cursor: null },
      },
      {
        method: "GET",
        path: "/bundles",
        body: { items: [{ id: "warn-common", name: "Common warninglist", purpose: "reference" }], next_cursor: null },
      },
    ]);

    const { qc } = renderLive("/overview");
    await screen.findByRole("heading", { name: "Overview", level: 1 });

    const finder = await openFinder("resolved alerts");
    const longTermLink = await screen.findByRole("link", { name: /Long-term storage/i });
    expect(longTermLink).toHaveAttribute("href", "/settings/retention/long-term-storage");

    // WebKit can send compositionend before the commit keydown, leaving only keyCode 229.
    for (const ime of [{ isComposing: true }, { isComposing: false, keyCode: 229 }]) {
      const allowed = fireEvent.keyDown(finder, { key: "Enter", ...ime });
      expect(window.location.pathname).toBe("/overview");
      expect(allowed).toBe(true);
      expect(finder).toBeInTheDocument();
    }
    fireEvent.keyDown(finder, { key: "Enter" });

    const longTermInput = await screen.findByLabelText("Long-term storage");
    await waitFor(() => expect(longTermInput).toHaveFocus());
    expect(window.location.pathname).toBe("/settings/retention/long-term-storage");

    // Edit another setting and keep focus there; a background settings refresh must preserve both draft and focus.
    const checksInput = screen.getByLabelText<HTMLInputElement>("Checks per minute");
    checksInput.focus();
    fireEvent.change(checksInput, { target: { value: "77" } });
    expect(checksInput).toHaveFocus();
    expect(checksInput.value).toBe("77");

    settingsVersion = "v2";
    maxDownloadMib = 512;
    await act(async () => {
      await qc.invalidateQueries({ queryKey: qk.settings });
    });
    await waitFor(() => {
      expect(screen.getByLabelText<HTMLInputElement>("Maximum download (MiB)").value).toBe("512");
    });
    expect(checksInput.value).toBe("77");
    expect(checksInput).toHaveFocus();

    // Repeatedly selecting the exact same setting focuses it without discarding the draft.
    await openFinder("resolved alerts");
    fireEvent.click(await screen.findByRole("link", { name: /Long-term storage/i }));
    expect(screen.queryByText("Discard unsaved changes?")).not.toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByLabelText("Long-term storage")).toHaveFocus();
    });
    expect(screen.getByLabelText<HTMLInputElement>("Checks per minute").value).toBe("77");

    // Navigating to a different field on /settings pushes history, keeps the draft, and focuses the new field.
    await openFinder("Checks per minute");
    fireEvent.click(await screen.findByRole("link", { name: /^Checks per minute/i }));
    expect(screen.queryByText("Discard unsaved changes?")).not.toBeInTheDocument();
    expect(window.location.pathname).toBe("/settings/dnssec/checks-per-minute");
    await waitFor(() => {
      expect(screen.getByLabelText("Checks per minute")).toHaveFocus();
    });
    expect(screen.getByLabelText<HTMLInputElement>("Checks per minute").value).toBe("77");

    // Browser Back within /settings preserves the draft and re-focuses the previous setting field.
    act(() => {
      const currentIdx = (window.history.state as { picketIndex?: number } | null)?.picketIndex ?? 2;
      window.history.replaceState({ picketIndex: currentIdx - 1 }, "", "/settings/retention/long-term-storage");
      window.dispatchEvent(new PopStateEvent("popstate", { state: { picketIndex: currentIdx - 1 } }));
    });
    await waitFor(() => {
      expect(screen.getByLabelText("Long-term storage")).toHaveFocus();
    });
    expect(screen.getByLabelText<HTMLInputElement>("Checks per minute").value).toBe("77");

    // Independent upstream group keeps its stable slug and focuses the enable switch while disabled,
    // then focuses the group selector once enabled, without showing an unavailable toast.
    await openFinder("independent upstream group");
    const ccLink = await screen.findByRole("link", { name: /^Independent upstream group/i });
    expect(ccLink).toHaveAttribute("href", "/settings/crosscheck/independent-upstream-group");
    fireEvent.click(ccLink);
    await waitFor(() => {
      expect(screen.getByRole("switch", { name: "Cross-check unsigned answers" })).toHaveFocus();
    });
    expect(screen.queryByText(/unavailable for the current configuration/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("switch", { name: "Cross-check unsigned answers" }));
    await openFinder("independent upstream group");
    fireEvent.click(await screen.findByRole("link", { name: /^Independent upstream group/i }));
    await waitFor(() => {
      expect(screen.getByRole("combobox", { name: "Independent upstream group" })).toHaveFocus();
    });
  });

  it("handles Administration deep links while loading, collapsed Release verification keys, repeated selection, Back, draft preservation, and unavailable fields", async () => {
    let releaseSettings!: () => void;
    const settingsGate = new Promise<void>((resolve) => {
      releaseSettings = resolve;
    });
    let settingsCalls = 0;
    let downloadsPort = 8444;

    mockApi([
      {
        method: "GET",
        path: "/settings",
        body: async () => {
          settingsCalls += 1;
          if (settingsCalls === 1) await settingsGate;
          const s = makeSettings({ version: `v${settingsCalls}`, release_keys: ["RWKeyAlpha123456"] });
          s.settings.downloads.port = downloadsPort;
          return s;
        },
      },
    ]);

    const { qc, unmount } = renderLive("/administration/downloads-port");
    expect(await screen.findByRole("heading", { name: "Administration", level: 1 })).toBeInTheDocument();
    const loading = await screen.findByText("Loading Core settings…");
    expect(within(loading.closest("section")!).getByText("Core hostnames")).toBeInTheDocument();
    expect(loading.closest('[data-settings-loading="true"]')).toBeInTheDocument();

    // Wait a frame while /settings is still pending: must NOT prematurely announce unavailable.
    await act(async () => {
      await new Promise((r) => requestAnimationFrame(r));
    });
    expect(screen.queryByText(/unavailable for the current configuration/i)).not.toBeInTheDocument();

    releaseSettings();
    const dlPortInput = await screen.findByLabelText<HTMLInputElement>("Downloads port");
    await waitFor(() => expect(dlPortInput).toHaveFocus());
    expect(loading).not.toBeInTheDocument();

    // Edit Administration port and keep focus there across a background settings refresh.
    const adminPortInput = screen.getByLabelText<HTMLInputElement>("Administration port");
    adminPortInput.focus();
    fireEvent.change(adminPortInput, { target: { value: "9443" } });
    downloadsPort = 8445;
    await act(async () => {
      await qc.invalidateQueries({ queryKey: qk.settings });
    });
    await waitFor(() => expect(dlPortInput.value).toBe("8445"));
    expect(adminPortInput.value).toBe("9443");
    expect(adminPortInput).toHaveFocus();

    // Selecting Release verification keys from Finder opens its collapsed <details> and focuses its copy control while keeping the draft.
    const details = document.querySelector<HTMLDetailsElement>('details[aria-label="Release verification keys"]');
    expect(details).not.toBeNull();
    expect(details?.open).toBe(false);

    await openFinder("Release verification keys");
    const keysLink = await screen.findByRole("link", { name: /^Release verification keys/i });
    expect(keysLink).toHaveAttribute("href", "/administration/release-verification-keys");
    fireEvent.click(keysLink);
    await waitFor(() => {
      expect(details?.open).toBe(true);
      expect(screen.getByRole("button", { name: "Copy public key" })).toHaveFocus();
    });
    expect(adminPortInput.value).toBe("9443");

    // Re-collapse and repeatedly select Release verification keys -> re-opens and re-focuses.
    if (details) details.open = false;
    await openFinder("Release verification keys");
    fireEvent.click(await screen.findByRole("link", { name: /^Release verification keys/i }));
    await waitFor(() => {
      expect(details?.open).toBe(true);
      expect(screen.getByRole("button", { name: "Copy public key" })).toHaveFocus();
    });

    // Browser Back to /admin/downloads-port preserves draft and focuses Downloads port.
    act(() => {
      const currentIdx = (window.history.state as { picketIndex?: number } | null)?.picketIndex ?? 1;
      window.history.replaceState({ picketIndex: currentIdx - 1 }, "", "/administration/downloads-port");
      window.dispatchEvent(new PopStateEvent("popstate", { state: { picketIndex: currentIdx - 1 } }));
    });
    await waitFor(() => expect(dlPortInput).toHaveFocus());
    expect(adminPortInput.value).toBe("9443");
    unmount();

    // Unavailable field deep link (/admin/certificate-file when web.tls is managed) announces unavailability once loaded.
    const unavail = renderLive("/administration/certificate-file");
    expect(await screen.findByText("This setting is unavailable for the current configuration.")).toBeInTheDocument();
    unavail.unmount();

    // Unknown field slug on /settings announces unavailability once loaded.
    const unknownField = renderLive("/settings/retention/nonexistent-field");
    expect(await screen.findByText("This setting is unavailable for the current configuration.")).toBeInTheDocument();
    unknownField.unmount();

    // Deep link to /ca/permitted-zones focuses Permitted zones once loaded.
    const caView = renderLive("/lan-ca/permitted-zones");
    const zonesInput = await screen.findByLabelText("Permitted zones");
    await waitFor(() => expect(zonesInput).toHaveFocus());
    caView.unmount();
  });

  it("opens collapsed feed Update thresholds via two-step Finder picker, preserves draft across refresh and repeated selection, and reports unavailable on manual feeds", async () => {
    const providerFeed = {
      id: "hagezi-pro",
      name: "HaGeZi Pro",
      format: "hosts",
      category: "security",
      enabled: true,
      provider: "hagezi",
      update_gates: { max_change_ratio: 0.5 },
    };
    const manualFeed = {
      id: "manual-list",
      name: "Manual list",
      format: "plain",
      category: "mixed",
      enabled: true,
    };
    let resolvedCalls = 0;

    mockApi([
      { method: "GET", path: "/feeds", body: { items: [providerFeed, manualFeed], next_cursor: null } },
      { method: "GET", path: "/feeds/status", body: [] },
      { method: "GET", path: "/feeds/hagezi-pro/status", body: { id: "hagezi-pro", entries: 100 } },
      { method: "GET", path: "/feeds/manual-list/status", body: { id: "manual-list", entries: 10 } },
      {
        method: "GET",
        path: "/feeds/hagezi-pro/resolved",
        body: () => {
          resolvedCalls += 1;
          return {
            stored: { update_gates: { max_change_ratio: 0.5 } },
            inherited: { update_gates: { max_change_ratio: 0.5, min_change_allowance: 25, confirm_after: "1h", max_parse_error_ratio: 0.05 } },
            effective: {
              ...providerFeed,
              update_gates: {
                max_change_ratio: 0.5,
                min_change_allowance: 25,
                confirm_after: "1h",
                max_parse_error_ratio: 0.05,
                reject_drop_min_entries: resolvedCalls > 1 ? 200 : 100,
              },
            },
            revision: `r${resolvedCalls}`,
          };
        },
      },
      {
        method: "GET",
        path: "/feeds/manual-list/resolved",
        body: {
          stored: {},
          inherited: { update_gates: { max_parse_error_ratio: 0.05 } },
          effective: { ...manualFeed, update_gates: { max_parse_error_ratio: 0.05 } },
          revision: "m1",
        },
      },
    ]);

    const { qc, unmount } = renderLive("/overview");
    await screen.findByRole("heading", { name: "Overview", level: 1 });

    // Two-step Finder setting search for Change limit (%) excludes manual feeds and supports Back to search.
    const searchInput = await openFinder("change limit");
    const popup = screen.getByRole("dialog");
    const settingButton = await within(popup).findByRole("button", { name: /Change limit \(%\)/i });
    fireEvent.click(settingButton);
    expect(within(popup).getByText("Change limit (%) · Feeds")).toBeInTheDocument();
    expect(within(popup).queryByText("Manual list")).not.toBeInTheDocument();

    fireEvent.click(within(popup).getByRole("button", { name: "Back to search" }));
    expect((searchInput as HTMLInputElement).value).toBe("change limit");
    fireEvent.change(searchInput, { target: { value: "browser rules" } });
    fireEvent.click(await within(popup).findByRole("button", { name: /^Browser rules/i }));
    expect(within(popup).queryByText("Manual list")).not.toBeInTheDocument();
    fireEvent.click(within(popup).getByRole("button", { name: "Back to search" }));
    fireEvent.change(searchInput, { target: { value: "change limit" } });

    fireEvent.click(await within(popup).findByRole("button", { name: /Change limit \(%\)/i }));
    fireEvent.change(searchInput, { target: { value: "hagezi" } });
    const targetLink = await within(popup).findByRole("link", { name: /HaGeZi Pro/i });
    expect(targetLink).toHaveAttribute("href", "/feeds/hagezi-pro/settings/change-limit");
    fireEvent.click(targetLink);

    // Collapsed Update thresholds <details> opens automatically and Change limit (%) gets focus.
    const changeLimitInput = await screen.findByLabelText<HTMLInputElement>("Change limit (%)");
    const thresholdsDetails = changeLimitInput.closest("details");
    expect(thresholdsDetails).not.toBeNull();
    await waitFor(() => {
      expect(thresholdsDetails?.open).toBe(true);
      expect(changeLimitInput).toHaveFocus();
    });

    // Editing the field and triggering a background refresh preserves the open <details>, draft, and focus.
    fireEvent.change(changeLimitInput, { target: { value: "61" } });
    expect(changeLimitInput.value).toBe("61");
    await act(async () => {
      await qc.invalidateQueries({ queryKey: qk.feedResolved("hagezi-pro") });
    });
    await waitFor(() => expect(resolvedCalls).toBeGreaterThanOrEqual(2));
    expect(thresholdsDetails?.open).toBe(true);
    expect(changeLimitInput.value).toBe("61");
    expect(changeLimitInput).toHaveFocus();

    // Repeated selection after collapsing re-opens <details>, focuses the input, and keeps the draft.
    if (thresholdsDetails) thresholdsDetails.open = false;
    await openFinder("change limit");
    const popup2 = screen.getByRole("dialog");
    fireEvent.click(await within(popup2).findByRole("button", { name: /Change limit \(%\)/i }));
    fireEvent.click(await within(popup2).findByRole("link", { name: /HaGeZi Pro/i }));
    await waitFor(() => {
      expect(thresholdsDetails?.open).toBe(true);
      expect(changeLimitInput).toHaveFocus();
    });
    expect(changeLimitInput.value).toBe("61");
    // Filtering the list while a setting field URL is active must NOT move the focus back to the field.
    const inspectorAside = document.querySelector<HTMLElement>("aside.inspector");
    if (inspectorAside) {
      inspectorAside.getBoundingClientRect = () =>
        ({ left: 800, right: 1200, top: 0, bottom: 900, width: 400, height: 900, x: 800, y: 0, toJSON: () => ({}) });
    }
    await chooseFilter("Provider");
    await act(async () => {
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    });
    expect(window.location.search).toBe("?show=provider");
    expect(changeLimitInput).not.toHaveFocus();
    unmount();

    // Deep link for a provider-only gate on a manual feed reports unavailability once loaded.
    const manualView = renderLive("/feeds/manual-list/settings/change-limit");
    expect(await screen.findByText("This setting is unavailable for the current configuration.")).toBeInTheDocument();
    manualView.unmount();
  });

  it("waits for UniFi controller readiness before focusing client Settings fields and filters conditional network settings", async () => {
    let releaseStatus!: () => void;
    const statusGate = new Promise<void>((resolve) => {
      releaseStatus = resolve;
    });

    mockApi([
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e1",
              name: "Home gateway",
              status: { edge: "e1", online: true, last_seen: T0, conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/unifi/clients",
        body: [makeClientView({ edge: "e1", id: "c-1", mac: "11:22:33:44:55:01", name: "Living room TV" })],
      },
      {
        method: "GET",
        path: "/devices",
        body: { items: [], next_cursor: null, total: 0, complete: true },
      },
      {
        method: "GET",
        path: "/unifi/status",
        body: async () => {
          await statusGate;
          return {
            edges: [
              {
                edge: "e1",
                name: "Home gateway",
                state: "active",
                ready: true,
                controller: { url: "https://unifi.home.arpa", generation: "g1" },
                site: { name: "Default", id: "default" },
                last_complete_read: { observed_at: T0 },
                capabilities: { write: true },
              },
            ],
          };
        },
      },
      { method: "GET", path: "/unifi/writes", body: [] },
      { method: "GET", path: "/profiles", body: { items: [{ id: "home", name: "Home" }], next_cursor: null } },
      { method: "GET", path: "/temp-allows", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/allow-grants", body: { items: [], next_cursor: null } },
    ]);

    const { unmount } = renderLive("/client-devices/e1%7Cc-1/settings/client-name");
    expect(await screen.findByLabelText("Client name")).toBeDisabled();

    // While /unifi/status is pending, must NOT prematurely report unavailable.
    await act(async () => {
      await new Promise((r) => requestAnimationFrame(r));
    });
    expect(screen.queryByText(/unavailable for the current configuration/i)).not.toBeInTheDocument();

    releaseStatus();
    await waitFor(() => {
      const aliasInput = screen.getByLabelText("Client name");
      expect(aliasInput).toBeEnabled();
      expect(aliasInput).toHaveFocus();
    });
    expect(screen.queryByText(/unavailable for the current configuration/i)).not.toBeInTheDocument();
    unmount();

    // Conditional network settings appear only for networks whose policy enables them.
    const makeFinderPolicy = (
      network: string,
      name: string,
      overrides: {
        destination?: "off" | "monitor" | "enforce";
        add_entries?: boolean;
        granularity?: "per_device" | "global";
        confirm_before_answer?: boolean;
        redirect?: boolean;
      } = {},
    ) => ({
      edge: "e1",
      network,
      name,
      generation: "g1",
      policy: {
        network,
        destination: overrides.destination ?? ("off" as const),
        add_entries: overrides.add_entries ?? true,
        granularity: overrides.granularity ?? ("per_device" as const),
        on_full: "reply_anyway" as const,
        confirm_before_answer: overrides.confirm_before_answer ?? false,
      },
      redirect: overrides.redirect ?? true,
      nat: [],
      editable: true,
      off_only: false,
    });
    const networkFixtures: Parameters<typeof buildFinderResults>[1] = {
      edges: [{ id: "e1", name: "Home gateway" }],
      networks: [
        { edge: "e1", generation: "g1", id: "lan-off", name: "LAN Off", enabled: true, bindings: [] },
        { edge: "e1", generation: "g1", id: "lan-no-entries", name: "LAN No Entries", enabled: true, bindings: [] },
        { edge: "e1", generation: "g1", id: "lan-monitor", name: "LAN Monitor", enabled: true, bindings: [] },
        { edge: "e1", generation: "g1", id: "lan-enforce", name: "LAN Enforce", enabled: true, bindings: [] },
        { edge: "e1", generation: "g1", id: "lan-confirm", name: "LAN Confirm", enabled: true, bindings: [] },
        { edge: "e1", generation: "g1", id: "lan-disabled-bound", name: "Disabled Bound", enabled: false, bindings: [] },
        { edge: "e1", generation: "g1", id: "lan-disabled-empty", name: "Disabled Empty", enabled: false, bindings: [] },
      ],
      networkBindings: [
        {
          id: "b-dis",
          edge: "e1",
          object: "lan-disabled-bound",
          profile: "p1",
          additional: false,
          name: "Disabled Bound",
          name_at_bind: "Disabled Bound",
          renamed: false,
          state: "object_disabled",
          created_at: "2026-12-19T00:00:00Z",
          updated_at: "2026-12-19T00:00:00Z",
        },
      ],
      networkPolicies: [
        makeFinderPolicy("lan-off", "LAN Off", { destination: "off", redirect: false }),
        makeFinderPolicy("lan-no-entries", "LAN No Entries", { destination: "enforce", add_entries: false }),
        makeFinderPolicy("lan-monitor", "LAN Monitor", { destination: "monitor", granularity: "global" }),
        makeFinderPolicy("lan-enforce", "LAN Enforce", { destination: "enforce" }),
        makeFinderPolicy("lan-confirm", "LAN Confirm", {
          destination: "enforce",
          granularity: "global",
          confirm_before_answer: true,
        }),
      ],
    };
    const confirmHit = buildFinderResults("Confirm before answering", networkFixtures).find(
      (h) => h.name === "Confirm before answering (Enforce)",
    );
    expect(confirmHit?.setting?.targets?.map((t) => t.name)).toEqual(["LAN Enforce", "LAN Confirm"]);
    const scopeHit = buildFinderResults("Firewall scope", networkFixtures).find(
      (h) => h.name === "Firewall scope",
    );
    expect(scopeHit?.setting?.targets?.map((t) => t.name)).toEqual(["LAN Monitor", "LAN Enforce", "LAN Confirm"]);
    const fullHit = buildFinderResults("When set is full", networkFixtures).find(
      (h) => h.name === "When set is full",
    );
    expect(fullHit?.setting?.targets?.map((t) => t.name)).toEqual(["LAN Enforce"]);
    const defaultProfileHit = buildFinderResults("Default profile", networkFixtures).find(
      (h) => h.name === "Default profile" && h.page === "networks",
    );
    expect(defaultProfileHit?.setting?.targets?.map((t) => t.name)).toContain("Disabled Bound");
    expect(defaultProfileHit?.setting?.targets?.map((t) => t.name)).not.toContain("Disabled Empty");
  });

  it("keeps every indexed live setting label aligned with its owning component source", () => {
    const read = (file: string) => readFileSync(path.join(import.meta.dirname, file), "utf8");
    const sourcesByPage: Record<string, string> = {
      settings: `${read("settings.tsx")}\n${read("safety.tsx")}\n${read("../lib/terms.ts")}`,
      admin: read("administration.tsx"),
      ca: read("recovery.tsx"),
      feeds: `${read("feed-settings.tsx")}\n${read("../lib/terms.ts")}`,
      profiles: `${read("profiles.tsx")}\n${read("profile-policy.tsx")}`,
      networks: read("networks.tsx"),
      unifi: `${read("edges.tsx")}\n${read("unifi-writes.tsx")}`,
      clients: read("unifi-writes.tsx"),
      lookups: `${read("lookups.tsx")}\n${read("lookup-editor.tsx")}`,
      bundles: read("bundles.tsx"),
      providers: `${read("providers.tsx")}\n${read("provider-source.tsx")}\n${read("provider-trigger.tsx")}`,
      upstreams: read("upstreams.tsx"),
      groups: read("upstreams.tsx"),
      zones: read("zones.tsx"),
      stores: read("trust-stores.tsx"),
      proxies: read("proxies.tsx"),
      secrets: read("secrets.tsx"),
      queues: read("queues.tsx"),
    };

    const dynamicFeedModeLabels = new Set([
      "DNS rules",
      "IP rules",
      "Browser rules",
      "Expire missing DNS rules after",
      "Expire missing IP rules after",
      "Expire missing Browser rules after",
      "Expire missing IDS rules after",
    ]);

    const missing: string[] = [];
    for (const entry of [...LIVE_INDEXED_SETTINGS.system, ...LIVE_INDEXED_SETTINGS.resource]) {
      if (entry.page === "feeds" && dynamicFeedModeLabels.has(entry.field)) continue;
      const src = sourcesByPage[entry.page];
      if (!src?.includes(entry.field)) {
        missing.push(`${entry.page}: ${entry.field}`);
      }
    }
    expect(missing).toEqual([]);
  });

  it("indexes lookup DNS rule IDs and module/self-test settings in Finder, navigates and focuses fields, handles unavailable deep links, and supports Back (#1192)", async () => {
    const dnsWithSelfTest = {
      id: "dns-st",
      name: "Quad9 Strict",
      module: "dns",
      category: "security" as const,
      preset: { id: "quad9", params: {} },
      config: {
        servers: { group: "g-1" },
        qtype: "A",
        rules: [
          { id: "11112222333344445555666677778888", verdict: "block", reason: "Preset rule", when: { rcode: ["NXDOMAIN"] } },
          { id: "9999aaaabbbbccccddddeeeeffff0000", verdict: "block", reason: "Custom EDE", when: { ede: [15] } },
        ],
        self_test: { name: "bad.test.example", expect: "block", cron: "0 */6 * * *" },
      },
    };
    const dnsSharedPreset = {
      id: "dns-bare",
      name: "Quad9 Backup",
      module: "dns",
      category: "security" as const,
      preset: { id: "quad9", params: {} },
      config: {
        servers: { group: "g-1" },
        qtype: "A",
        rules: [
          { id: "11112222333344445555666677778888", verdict: "block", reason: "Preset rule", when: { rcode: ["NXDOMAIN"] } },
        ],
      },
    };
    const httpProvider = {
      id: "http-intel",
      name: "Intel HTTP",
      module: "http_json",
      category: "security" as const,
      config: {
        method: "GET",
        url: "https://intel.example/v1/{domain}",
        headers: { Authorization: "Bearer ${secret:super_secret_token}" },
        verdict: { path: "$.score", block_if: ">= 7" },
      },
    };

    const resolvedOf = (p: Record<string, unknown>) => ({
      stored: p,
      inherited: {},
      effective: {
        before_answer_timeout_ms: 250,
        after_answer_timeout_ms: 5000,
        fail_mode: "open",
        retries: true,
        cache: { block_ttl_s: 3600, clean_ttl_s: 3600, unknown_ttl_s: 300, error_ttl_s: 60 },
        scope: { qtypes: ["A", "AAAA"], include_bundles: [], exclude_bundles: [] },
        ...p,
      },
      provenance: {},
      layers: [],
    });

    mockApi([
      {
        method: "GET",
        path: "/lookup-providers",
        pure: true,
        body: { items: [dnsWithSelfTest, dnsSharedPreset, httpProvider], next_cursor: null },
      },
      { method: "GET", path: "/lookup-modules", pure: true, body: [] },
      { method: "GET", path: "/upstream-groups", pure: true, body: { items: [{ id: "g-1", name: "Group 1", upstreams: [], strategy: "fastest", optimistic: true, exclude: [], members: [] }], next_cursor: null } },
      { method: "GET", path: "/upstreams", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/logs", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      { method: "GET", path: "/lookup-providers/dns-st/resolved", pure: true, body: resolvedOf(dnsWithSelfTest) },
      { method: "GET", path: "/lookup-providers/dns-bare/resolved", pure: true, body: resolvedOf(dnsSharedPreset) },
      { method: "GET", path: "/lookup-providers/http-intel/resolved", pure: true, body: resolvedOf(httpProvider) },
    ]);

    // 1. Pure index checks: DNS rule IDs match custom & shared preset providers without exposing secrets;
    //    module-specific and self-test settings only list eligible providers.
    const finderData: Parameters<typeof buildFinderResults>[1] = {
      lookups: [dnsWithSelfTest, dnsSharedPreset, httpProvider],
    };
    const customRuleHits = buildFinderResults("9999aaaabbbbccccddddeeeeffff0000", finderData).filter((h) => h.page === "lookups" && !h.setting);
    expect(customRuleHits.map((h) => h.id)).toEqual(["dns-st"]);

    const sharedRuleHits = buildFinderResults("11112222333344445555666677778888", finderData).filter((h) => h.page === "lookups" && !h.setting);
    expect(sharedRuleHits.map((h) => h.id).toSorted()).toEqual(["dns-bare", "dns-st"]);

    const secretHits = buildFinderResults("super_secret_token", finderData).filter((h) => h.page === "lookups");
    expect(secretHits).toHaveLength(0);

    const urlSetting = buildFinderResults("URL template", finderData).find((h) => h.name === "URL template" && h.setting);
    expect(urlSetting?.setting?.targets?.map((t) => t.id)).toEqual(["http-intel"]);

    const qtypeSetting = buildFinderResults("Query type", finderData).find((h) => h.name === "Query type" && h.setting);
    expect(qtypeSetting?.setting?.targets?.map((t) => t.id).toSorted()).toEqual(["dns-bare", "dns-st"]);

    const testDomainSetting = buildFinderResults("Test domain", finderData).find((h) => h.name === "Test domain" && h.setting);
    expect(testDomainSetting?.setting?.targets?.map((t) => t.id)).toEqual(["dns-st"]);

    // 2. End-to-end Finder keyboard navigation to a lookup setting opens /lookups/:id/settings/:field and focuses the control.
    const { unmount } = renderLive("/overview");
    await screen.findByRole("heading", { name: "Overview", level: 1 });

    const finderInput = await openFinder("URL template");
    const popup = screen.getByRole("dialog");
    expect(await within(popup).findByRole("button", { name: /URL template/i })).toBeInTheDocument();
    fireEvent.keyDown(finderInput, { key: "Enter" });
    expect(await within(popup).findByText("URL template · Lookup providers")).toBeInTheDocument();
    expect(within(popup).getByRole("link", { name: /Intel HTTP/i })).toHaveAttribute(
      "href",
      "/lookup-providers/http-intel/settings/url-template",
    );
    fireEvent.keyDown(finderInput, { key: "Enter" });

    const urlField = await screen.findByLabelText("URL template");
    await waitFor(() => expect(urlField).toHaveFocus());
    expect(window.location.pathname).toBe("/lookup-providers/http-intel/settings/url-template");

    // Browser Back returns to the previous page cleanly.
    act(() => {
      const currentIdx = (window.history.state as { picketIndex?: number } | null)?.picketIndex ?? 1;
      window.history.replaceState({ picketIndex: currentIdx - 1 }, "", "/overview");
      window.dispatchEvent(new PopStateEvent("popstate", { state: { picketIndex: currentIdx - 1 } }));
    });
    expect(await screen.findByRole("heading", { name: "Overview", level: 1 })).toBeInTheDocument();
    unmount();

    // 3. Direct deep link to a module-mismatched or disabled self-test setting announces unavailability after loading.
    const badModuleLink = renderLive("/lookup-providers/dns-bare/settings/url-template");
    expect(await screen.findByText("This setting is unavailable for the current configuration.")).toBeInTheDocument();
    badModuleLink.unmount();

    const disabledSelfTestLink = renderLive("/lookup-providers/dns-bare/settings/test-domain");
    expect(await screen.findByText("This setting is unavailable for the current configuration.")).toBeInTheDocument();
    disabledSelfTestLink.unmount();
  });
});

describe("live Finder resource names and page aliases", () => {
  it("refreshes DNS names and group labels, preserves gateway keys and opens exact destinations", async () => {
    const profile = { id: "p1", name: "Family", dns_name: "first-label" };
    const group = { id: "g1", name: "First resolver" };
    const network = { id: "shared", generation: "g1", bindings: [], name: "Office" };
    mockApi([
      { path: "/profiles", body: { items: [profile], next_cursor: null } },
      { path: "/upstream-groups", body: { items: [group], next_cursor: null } },
      { path: "/forward-zones", body: { items: [{ id: "z1", zone: "sub.unsafe.test", group: "g1" }], next_cursor: null } },
      { path: "/unifi/networks", body: [
        { ...network, edge: "north", subnets: ["10.1.0.1/24"] },
        { ...network, edge: "south", subnets: ["10.2.0.1/24", "fd00:2::1/64"] },
      ] },
      { path: "/alerts", body: { items: [{
        id: 99, kind: "category_blocked", type: "security", area: "traffic", severity: "warning", state: "open",
        title: "Blocked unsafe.test", details: { name: "unsafe.test" }, first_seen: T0, last_seen: T0,
        count: 1, dedupe_key: "test", resolved_by_hand: false,
      }], next_cursor: null } },
    ]);

    const { qc } = renderLive("/overview");
    await screen.findByRole("heading", { name: "Overview", level: 1 });
    let input = await openFinder("first-label");
    const result = (href: string) => document.querySelector<HTMLAnchorElement>(`.matches a[href="${href}"]`);
    const search = (value: string) => fireEvent.change(input, { target: { value } });
    await waitFor(() => expect(result("/profiles/p1")).toHaveTextContent("Family"));
    input.focus();
    for (const ime of [{ isComposing: true }, { keyCode: 229 }]) {
      expect(fireEvent.keyDown(input, { key: "ArrowDown", ...ime })).toBe(true);
      expect(input).toHaveFocus();
    }
    fireEvent.keyDown(input, { key: "ArrowDown" });
    expect(result("/profiles/p1")).toHaveFocus();
    fireEvent.keyDown(result("/profiles/p1")!, { key: "ArrowUp" });
    expect(input).toHaveFocus();
    search("First resolver");
    await waitFor(() => expect(result("/forward-zones/z1")).toHaveTextContent("sub[.]unsafe[.]test"));
    expect(result("/upstream-groups/g1")).toHaveTextContent("First resolver");
    qc.setQueryData(qk.config("profiles"), [{ ...profile, dns_name: "second-label" }]);
    qc.setQueryData(qk.config("upstream-groups"), [{ ...group, name: "Second resolver" }]);
    await waitFor(() => expect(result("/forward-zones/z1")).toBeNull());
    expect(result("/upstream-groups/g1")).toBeNull();
    search("first-label");
    expect(result("/profiles/p1")).toBeNull();
    search("10.1.0.1/24");
    expect(result("/networks/shared")).toHaveTextContent("Office");
    // The other gateway's network has the same ID but not this subnet.
    expect(document.querySelectorAll('.matches a[href="/networks/shared"]')).toHaveLength(1);
    search("g1");
    expect(result("/forward-zones/z1")).toHaveTextContent("sub[.]unsafe[.]test");
    search("sub[.]unsafe[.]test");
    expect(result("/forward-zones/z1")).toHaveTextContent("sub[.]unsafe[.]test");
    expect(result("/queries?qname=sub.unsafe.test")).toHaveTextContent("sub[.]unsafe[.]test");

    for (const [query, href] of [
      ["SECOND-LABEL", "/profiles/p1"],
      ["Second resolver", "/forward-zones/z1"],
      ["FD00:2::1/64", "/networks/shared"],
      ["Browser extension", "/browser-integration"],
      ["Browser lists", "/browser-integration"],
      ["Suricata rules", "/ids-integration"],
    ] as const) {
      if (!input.isConnected) input = await openFinder(query);
      else search(query);
      await waitFor(() => expect(result(href)).toBeInTheDocument());
      fireEvent.click(result(href)!);
      expect(window.location.pathname + window.location.search).toBe(href);
      window.history.back();
      await waitFor(() => expect(window.location.pathname).toBe("/overview"));
    }
  });
});

it("finds a plugin and its lookup providers by the plugin's name and by its module", () => {
  const plugins = [{
    module: "faulty_lookup", name: "Office reputation", kind: "lookup" as const, version: "1.0.0", file_name: "x", size: 1, uploaded_at: "2026-12-30T10:00:00Z",
    waiting: null, off: false, removed: false, built_in: null, set_aside: false, providers: [], last_error: null,
  }];
  const lookups = [{ id: "asked", name: "Asked", module: "faulty_lookup" }];
  const lookupModules = [{ id: "faulty_lookup", name: "Office reputation" }];
  for (const term of ["office rep", "faulty_lo"]) {
    const found = buildFinderResults(term, { plugins, lookups, lookupModules }).filter((r) => r.id !== undefined && !r.setting);
    expect(found.map((r) => [r.page, r.id, r.name]), term).toEqual([["lookups", "asked", "Asked"], ["plugins", "faulty_lookup", "Office reputation"]]);
  }
});

describe("what the search finds besides a record's name and ID", () => {
  const edge = { id: "e1", name: "Home gateway", status: { edge: "e1", online: false, last_seen: T0, edge_version: "1.0.5", conditions: [], guard: { state: "not_installed" } } };
  const data = {
    edges: [edge],
    unifiDevices: [{ id: "ap", edge: "e1", name: "Hall", model: "Ceiling AP", adoption: "pending", connected: true }],
    profiles: [{ id: "kids", name: "Kids", upstream_group: "g1", colour: "olive" }],
    networks: [{ id: "lan", edge: "e1", generation: "g", name: "Office", vlan: 30, purpose: "guest", bindings: [] }],
    networkBindings: [
      { id: "b1", edge: "e1", object: "lan", profile: "kids", additional: false, state: "active", name_at_bind: "Office" },
      { id: "b2", edge: "gone", object: "attic", profile: "kids", additional: false, state: "object_missing", name_at_bind: "Attic" },
    ],
    networkPolicies: [],
    feeds: [{ id: "f1", name: "Ads", provider: "p1" }],
    providers: [{ id: "p1", name: "Partner", module: "github_repo" }],
    downloadModules: [{ id: "github_repo", name: "Repository" }],
    upstreams: [{ id: "u1", name: "Fast", ip: "192.0.2.53", operator: "example-op", protocol: "dot" }],
    groups: [{ id: "g1", name: "Resolvers", strategy: "fastest", proxy: "exit" }],
    secrets: [{ name: "token", display_name: "Token", source: "vault", edges: [] }],
    queues: [{ id: "q1", name: "Notices", queue_url: "https://sqs.example.test/1/notices" }],
    plugins: [{ module: "lists", name: "Lists", version: "4.5.6", providers: [{ id: "p2", name: "Nightly" }] }],
  } as unknown as FinderData;

  it.each([
    ["offline", "unifi", "Home gateway", "Gateway"],
    ["not installed", "unifi", "Home gateway", "Gateway"],
    ["1.0.5", "unifi", "Home gateway", "Gateway"],
    ["pending adoption", "unifi", "Hall", "Ceiling AP"],
    ["resolvers", "profiles", "Kids", "Profile · Resolvers"],
    ["olive", "profiles", "Kids", "Profile · Olive"],
    ["vlan 30", "networks", "Office", "Network · Home gateway"],
    ["guest", "networks", "Office", "Network · Home gateway"],
    ["partner", "feeds", "Ads", "Feeds · Partner"],
    ["repository", "providers", "Partner", "Feed providers · Repository"],
    ["github_repo", "providers", "Partner", "Feed providers · github_repo"],
    ["192.0.2.53", "upstreams", "Fast", "Upstream · 192.0.2.53"],
    ["example-op", "upstreams", "Fast", "Upstream · example-op"],
    ["fastest", "groups", "Resolvers", "Upstream group · fastest"],
    ["vault", "secrets", "Token", "Secret · vault"],
    ["sqs.example", "queues", "Notices", "SQS queue · https://sqs.example.test/1/notices"],
    ["4.5.6", "plugins", "Lists", "Plugin · 4.5.6"],
    ["nightly", "plugins", "Lists", "Plugin · Nightly"],
  ])("%s: %s", (term, page, name, detail) => {
    const found = buildFinderResults(term, data).filter((r) => r.page === page && r.id && !r.field);
    expect(found).toEqual([expect.objectContaining({ name, detail })]);
  });

  it("finds the networks of a profile, with one that is left of a removed gateway", () => {
    const found = buildFinderResults("kids", data).filter((r) => r.page === "networks" && r.id);
    expect(found.map((r) => [r.name, r.id])).toEqual([["Office", "e1:lan"], ["Attic", "gone:attic"]]);
  });

  it("puts the records with a matching name first", () => {
    const feeds = [{ id: "a", name: "Ads", provider: "p1" }, { id: "b", name: "Partner picks" }];
    const found = buildFinderResults("partner", { ...data, feeds }).filter((r) => r.page === "feeds" && r.id);
    expect(found.map((r) => r.name)).toEqual(["Partner picks", "Ads"]);
  });

  it("puts a page or a record of exactly that name before everything else, also when many more match", () => {
    const many = Array.from({ length: 8 }, (_, i) => ({ id: `f${i}`, name: `Default list ${i}` }));
    const found = (term: string) => buildFinderResults(term, { profiles: [{ id: "default", name: "Default" }], feeds: [...many, { id: "x", name: "default" }] });
    expect(found(" Default ").slice(0, 2)).toMatchObject([{ page: "profiles", id: "default" }, { page: "feeds", id: "x" }]);
    expect(found("feeds")[0]).toMatchObject({ page: "feeds", detail: "Page" });
    // In one page's own search too.
    expect(buildFinderResults("default", { feeds: [...many, { id: "x", name: "default" }] }, "feeds")[0]).toMatchObject({ id: "x" });
  });
});

it("shows every matching setting, which the whole search has ten of", async () => {
  mockApi([]);
  renderLive("/overview");
  await screen.findByRole("heading", { name: "Overview", level: 1 });
  const many = buildFinderResults("dns", {}, "settings");
  expect(many.length).toBeGreaterThan(10);
  const found = buildFinderResults("dns", {});
  expect(found.filter((r) => many.some((m) => m.page === r.page && m.name === r.name))).toHaveLength(10);
  expect(found).toContainEqual(expect.objectContaining({ page: "settings", name: `Show all ${many.length} matching settings`, all: true }));
  await openFinder("dns");
  const dialog = screen.getByRole("dialog", { name: "Search Picket" });
  fireEvent.click(await within(dialog).findByRole("button", { name: /^Show all \d+ matching settings/ }));
  expect(within(dialog).queryByRole("button", { name: /^Show all/ })).toBeNull();
  expect(dialog.querySelectorAll(".matches :is(a, button)").length).toBeGreaterThan(10);
});

it("offers the lookup time budget only for a profile with a lookup before answering", () => {
  const profile = (id: string, timing: string) => ({ id, name: id, upstream_group: "g", lookup_providers: [{ provider: "p", timing }] });
  const targets = (...profiles: object[]) =>
    buildFinderResults("lookup time budget", { profiles }).find((r) => r.setting)?.setting?.targets?.map((t) => t.id);
  expect(targets(profile("late", "after_answer"))).toBeUndefined();
  expect(targets(profile("late", "after_answer"), profile("sync", "before_answer"))).toEqual(["sync"]);
});

it("shows every match of one page in the search, and goes back", async () => {
  const items = Array.from({ length: 8 }, (_, i) => ({ id: `f${i}`, name: `Partner list ${i}` }));
  mockApi([
    { path: "/feeds", body: { items, next_cursor: null } },
    { path: "/upstreams", body: { items: [{ id: "u", name: "Partner DNS" }], next_cursor: null } },
  ]);
  renderLive("/overview");
  await screen.findByRole("heading", { name: "Overview", level: 1 });
  const input = await openFinder("partner");
  const popup = within(screen.getByRole("dialog", { name: "Search Picket" }));
  const lists = () => popup.queryAllByRole("link", { name: /^Partner list/ });
  const more = await popup.findByRole("button", { name: /Show all 8 matches in Feeds/ });
  expect(lists()).toHaveLength(5);
  fireEvent.click(more);
  expect(lists()).toHaveLength(8);
  expect(popup.queryByRole("link", { name: /Partner DNS/ })).toBeNull();
  expect(input).toHaveFocus();
  // Typing goes on among the feeds.
  fireEvent.change(input, { target: { value: "list 7" } });
  expect(popup.getAllByRole("link")).toHaveLength(1);
  fireEvent.change(input, { target: { value: "none of them" } });
  expect(popup.getByText("No matching records.")).toBeInTheDocument();
  fireEvent.change(input, { target: { value: "partner" } });
  fireEvent.click(popup.getByRole("button", { name: "Back to search" }));
  expect(lists()).toHaveLength(5);
  expect(popup.getByRole("link", { name: /Partner DNS/ })).toBeInTheDocument();
});
