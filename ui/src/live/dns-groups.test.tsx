import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { qk } from "@/api/queries/keys";
import type {
  EdgeView,
  ForwardZoneDef,
  LookupProviderDef,
  ProfileDef,
  ProxyDef,
  UpstreamDef,
  UpstreamGroupDef,
} from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { typeChoice } from "@/test/choices";
import { createdId, GENERATED_ID } from "@/test/generated-id";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { NetStore } from "@/test/net-model";
import { LiveApp } from "./app";
import {
  classifyLiveDnsGroups,
  encryptedGroupUnavailableReason,
  groupConsumerRequirements,
  lookupGroupUnavailableReason,
  proxyReachabilityProblem,
} from "./dns-groups";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function navigateLive(path: string) {
  window.history.pushState(null, "", path);
  window.dispatchEvent(new PopStateEvent("popstate"));
}

async function openChoice(comboboxName: string, scope?: HTMLElement) {
  const trigger = scope
    ? within(scope).getByRole("combobox", { name: comboboxName })
    : screen.getByRole("combobox", { name: comboboxName });
  fireEvent.click(trigger);
  await screen.findByRole("listbox");
}

async function closeChoice(comboboxName: string, scope?: HTMLElement) {
  const trigger = scope
    ? within(scope).getByRole("combobox", { name: comboboxName })
    : screen.getByRole("combobox", { name: comboboxName });
  fireEvent.click(trigger);
  await waitFor(() => expect(screen.queryByRole("listbox")).not.toBeInTheDocument());
}

async function chooseOption(comboboxName: string, optionName: string | RegExp, scope?: HTMLElement) {
  await openChoice(comboboxName, scope);
  const opt = await screen.findByRole("option", { name: optionName });
  fireEvent.pointerDown(opt);
  fireEvent.pointerUp(opt);
  fireEvent.click(opt);
  await waitFor(() => expect(screen.queryByRole("listbox")).not.toBeInTheDocument());
}

function makeSettingsResponse(overrides?: {
  version?: string;
  stored?: string[];
  shortTerm?: string;
  dnssecGroup?: string;
  crosscheckEnabled?: boolean;
  crosscheckGroup?: string | null;
}) {
  return {
    version: overrides?.version ?? "v1",
    stored: overrides?.stored ?? [],
    read_only: [],
    release_keys: [],
    crosscheck_paused: false,
    crosscheck_conflicts: [],
    settings: {
      retention: { short_term: overrides?.shortTerm ?? "3d", long_term: "60d", raw_downloads_previous: 2 },
      feeds: { max_download_mib: 256, max_per_provider: 50 },
      dnssec: { audit: { enabled: true }, group: overrides?.dnssecGroup ?? "cloudflare", dedupe_window: "1d", max_per_minute: 120 },
      crosscheck: {
        enabled: overrides?.crosscheckEnabled ?? false,
        group: overrides?.crosscheckGroup ?? null,
        dedupe_window: "1d",
        max_per_minute: 60,
        negative: true,
        sinkhole: true,
      },
      resolver: "system",
      metrics: { enabled: false, port: 9464, bind: null },
    },
    lanca: { zones: ["home.arpa"], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
  };
}

function makeEmptyDnssecRoutes(): Route[] {
  return [
    { method: "GET", path: "/forward-zones", pure: true, body: { items: [], next_cursor: null } },
    { method: "GET", path: "/alerts", pure: true, body: { items: [], next_cursor: null } },
  ];
}

function mockUpstreamIdentityEnv(initialUpstreams: Record<string, unknown>[]) {
  const store = new NetStore(initialUpstreams, []);
  const createdBodies: Record<string, unknown>[] = [];
  const updatedBodies: Record<string, unknown>[] = [];
  const api = mockApi([
    { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
    {
      method: "POST",
      path: "/upstreams",
      status: 201,
      body: (c: Call) => {
        const body = c.body as Record<string, unknown>;
        createdBodies.push(body);
        store.upstreams.push(body);
        return { id: String(body.id), entity: store.upstream(String(body.id)) ?? body, warnings: [] };
      },
    },
    {
      method: "PUT",
      path: "/upstreams/q9-preset",
      body: (c: Call) => {
        const body = c.body as Record<string, unknown>;
        updatedBodies.push(body);
        return { id: "q9-preset", entity: body, warnings: [] };
      },
    },
    { method: "GET", path: "/upstream-groups", pure: true, body: { items: [], next_cursor: null } },
    { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
    { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
    { method: "GET", path: "/upstreams/q9-preset/health", pure: true, body: { upstream_id: "q9-preset", sender: "core", paths: [] } },
  ]);
  return { createdBodies, updatedBodies, api };
}

function makeCrosscheckScenario(initial?: {
  crosscheckEnabled?: boolean;
  crosscheckGroup?: string | null;
  profileGroup?: string;
}) {
  let settingsVersion = "v1";
  let crosscheckEnabled = initial?.crosscheckEnabled ?? true;
  let crosscheckGroup: string | null =
    initial?.crosscheckGroup !== undefined ? initial.crosscheckGroup : "quad9";
  let dnssecMaxPerMinute = 120;
  let stored = crosscheckEnabled ? ["crosscheck.enabled", "crosscheck.group"] : [];
  let profileGroup = initial?.profileGroup ?? "cloudflare";
  let alertState: "none" | "open" | "resolved" = "none";
  let alertCount = 0;
  const putSettingsBodies: Record<string, unknown>[] = [];

  const upstreams = [
    { id: "cf-1", name: "Cloudflare 1", protocol: "dot", ip: "1.1.1.1", port: 853, tls_host: "one.one.one.one", operator: "cloudflare", block_page_ips: [] },
    { id: "q9-1", name: "Quad9 1", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9", block_page_ips: [] },
    { id: "nd-1", name: "NextDNS 1", protocol: "dot", ip: "45.90.28.0", port: 853, tls_host: "abc.dns.nextdns.io", operator: "nextdns", block_page_ips: [] },
  ];
  const groups = [
    { id: "cloudflare", name: "Cloudflare", upstreams: ["cf-1"], strategy: "fastest", optimistic: true, exclude: [], members: [] },
    { id: "quad9", name: "Quad9", upstreams: ["q9-1"], strategy: "fastest", optimistic: true, exclude: [], members: [] },
    { id: "nextdns", name: "NextDNS", upstreams: ["nd-1"], strategy: "fastest", optimistic: true, exclude: [], members: [] },
  ];

  const isConflicting = () => crosscheckEnabled && crosscheckGroup !== null && crosscheckGroup === profileGroup;
  const reconcileAlert = () => {
    if (isConflicting()) {
      if (alertState !== "open") alertCount += 1;
      alertState = "open";
    } else if (alertState === "open") {
      alertState = "resolved";
    }
  };
  const buildSettings = () => ({
    version: settingsVersion,
    stored: [...stored],
    read_only: [],
    release_keys: [],
    crosscheck_paused: isConflicting(),
    crosscheck_conflicts: isConflicting()
      ? [
          {
            upstream: "q9-1",
            forwarding_upstream: "q9-1",
            forwarding_groups: [profileGroup],
            code: "crosscheck_forwards",
            detail: "q9-1",
            message: "Quad9 1 answers the cross-check and also forwards queries (group quad9)",
          },
        ]
      : [],
    settings: {
      retention: { short_term: "3d", long_term: "60d", raw_downloads_previous: 2 },
      feeds: { max_download_mib: 256, max_per_provider: 50 },
      dnssec: { audit: { enabled: true }, group: "cloudflare", dedupe_window: "1d", max_per_minute: dnssecMaxPerMinute },
      crosscheck: { enabled: crosscheckEnabled, group: crosscheckGroup, dedupe_window: "1d", max_per_minute: 60, negative: true, sinkhole: true },
      resolver: "system",
      metrics: { enabled: false, port: 9464, bind: null },
    },
    lanca: { zones: ["home.arpa"], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
  });

  mockApi([
    { method: "GET", path: "/settings", pure: true, body: buildSettings },
    {
      method: "PUT",
      path: "/settings",
      body: (c: Call) => {
        const b = c.body as {
          crosscheck?: { enabled?: boolean | null; group?: string | null };
          dnssec?: { max_per_minute?: number | null };
        };
        putSettingsBodies.push(b);
        if (b.crosscheck) {
          if (Object.hasOwn(b.crosscheck, "enabled")) {
            if (b.crosscheck.enabled === null) {
              crosscheckEnabled = false;
              stored = stored.filter((k) => k !== "crosscheck.enabled");
            } else if (typeof b.crosscheck.enabled === "boolean") {
              crosscheckEnabled = b.crosscheck.enabled;
              if (!stored.includes("crosscheck.enabled")) stored.push("crosscheck.enabled");
            }
          }
          if (Object.hasOwn(b.crosscheck, "group")) {
            if (b.crosscheck.group === null) {
              crosscheckGroup = null;
              stored = stored.filter((k) => k !== "crosscheck.group");
            } else if (typeof b.crosscheck.group === "string") {
              crosscheckGroup = b.crosscheck.group;
              if (!stored.includes("crosscheck.group")) stored.push("crosscheck.group");
            }
          }
        }
        if (typeof b.dnssec?.max_per_minute === "number") {
          dnssecMaxPerMinute = b.dnssec.max_per_minute;
          if (!stored.includes("dnssec.max_per_minute")) stored.push("dnssec.max_per_minute");
        }
        settingsVersion = `v${putSettingsBodies.length + 1}`;
        reconcileAlert();
        return buildSettings();
      },
    },
    { method: "GET", path: "/upstreams", pure: true, body: { items: upstreams, next_cursor: null } },
    { method: "GET", path: "/upstream-groups", pure: true, body: { items: groups, next_cursor: null } },
    { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
    { method: "GET", path: "/forward-zones", pure: true, body: { items: [], next_cursor: null } },
    { method: "GET", path: "/bundles", pure: true, body: { items: [], next_cursor: null } },
    { method: "GET", path: "/unifi/profile-usage", pure: true, body: [] },
    {
      method: "GET",
      path: "/profiles",
      pure: true,
      body: () => ({
        items: [{ id: "default", name: "Default", dns_name: "default", colour: "teal", upstream_group: profileGroup, block: [], allow: [] }],
        next_cursor: null,
      }),
    },
    {
      method: "GET",
      path: "/profiles/default/resolved",
      pure: true,
      body: () => ({
        stored: { id: "default", name: "Default", dns_name: "default", colour: "teal", upstream_group: profileGroup, block: [], allow: [] },
        effective: { id: "default", name: "Default", dns_name: "default", colour: "teal", upstream_group: profileGroup, block: [], allow: [] },
        inherited: {},
        revision: `p-${profileGroup}`,
      }),
    },
    {
      method: "PUT",
      path: "/profiles/default",
      body: (c: Call) => {
        const b = c.body as { upstream_group?: string };
        if (b.upstream_group) profileGroup = b.upstream_group;
        reconcileAlert();
        return { ok: true };
      },
    },
    {
      method: "GET",
      path: "/alerts",
      pure: true,
      body: (c: Call) => {
        const wantState = c.query.get("state");
        const items =
          alertState === "none"
            ? []
            : [
                {
                  id: 42,
                  kind: "crosscheck_paused",
                  dedupe_key: "crosscheck_paused",
                  title: "Independent DNS checks paused",
                  type: "operational",
                  area: "health",
                  severity: "warning",
                  edge: null,
                  bundle: null,
                  feed: null,
                  feed_provider: null,
                  first_seen: "2026-12-19T10:00:00Z",
                  last_seen: "2026-12-19T10:00:00Z",
                  count: 1,
                  state: alertState,
                  resolved_by_hand: false,
                  details: { group: crosscheckGroup, status: alertState === "open" ? "paused" : "resumed" },
                },
              ];
        return {
          items: wantState ? items.filter((a) => a.state === wantState) : items,
          next_cursor: null,
        };
      },
    },
  ]);

  return {
    putSettingsBodies,
    state: () => ({ crosscheckEnabled, crosscheckGroup, dnssecMaxPerMinute, profileGroup, alertState, alertCount }),
  };
}

describe("live DNS group eligibility helper", () => {
  const upstreams: UpstreamDef[] = [
    { id: "cf-1", name: "Cloudflare 1", protocol: "dot", ip: "1.1.1.1", port: 853, tls_host: "one.one.one.one", operator: "cloudflare" },
    { id: "q9-1", name: "Quad9 1", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9" },
    { id: "udp-1", name: "LAN UDP", protocol: "udp", ip: "192.168.1.53", port: 53, operator: "office-dns" },
  ];
  const proxies: ProxyDef[] = [
    { id: "px-core", name: "Core proxy", protocol: "https", address: "192.0.2.10:443", reachable_from: { core: true, edges: "all" } },
    { id: "px-edge", name: "Edge proxy", protocol: "https", address: "192.0.2.11:443", reachable_from: { core: false, edges: "all" } },
  ];
  const groups: UpstreamGroupDef[] = [
    { id: "g-cf", name: "Cloudflare", upstreams: ["cf-1"] },
    { id: "g-q9", name: "Quad9", upstreams: ["q9-1"], proxy: "px-core" },
    { id: "g-udp", name: "Office UDP", upstreams: ["udp-1"] },
    { id: "g-mixed", name: "Mixed", upstreams: ["q9-1", "udp-1"] },
    { id: "g-edge-only", name: "Edge proxied", upstreams: ["q9-1"], proxy: "px-edge" },
    { id: "g-empty", name: "Empty", upstreams: [] },
    { id: "g-missing-up", name: "Missing member", upstreams: ["does-not-exist"] },
  ];
  const profiles: ProfileDef[] = [{ id: "default", name: "Default", upstream_group: "g-cf" }];
  const zones: ForwardZoneDef[] = [];

  it("explains unavailable, missing, lookup, and independent group choices", () => {
    expect(proxyReachabilityProblem(null, proxies, { core: true })).toBeNull();
    expect(proxyReachabilityProblem("px-core", proxies, { core: true })).toBeNull();
    expect(proxyReachabilityProblem("px-edge", proxies, { core: true })).toBe("Proxy unavailable to Core");
    expect(proxyReachabilityProblem("px-missing", proxies, { core: true })).toMatch(/^Missing proxy/);

    expect(encryptedGroupUnavailableReason({ upstreams: ["q9-1"], proxy: "px-core" }, upstreams, proxies)).toBeNull();
    expect(encryptedGroupUnavailableReason({ upstreams: ["udp-1"] }, upstreams, proxies)).toBe("Requires DoH or DoT");
    expect(encryptedGroupUnavailableReason({ upstreams: ["q9-1"], proxy: "px-edge" }, upstreams, proxies)).toBe("Proxy unavailable to Core");
    expect(lookupGroupUnavailableReason({ upstreams: ["udp-1"] }, upstreams, proxies)).toBeNull();
    expect(lookupGroupUnavailableReason({ upstreams: ["udp-1"], proxy: "px-edge" }, upstreams, proxies)).toBe("Proxy unavailable to Core");

    const dns = classifyLiveDnsGroups({ groups, upstreams, proxies, profiles, zones });
    expect(dns.unavailable("")).toBeUndefined();
    expect(dns.unavailable("$create")).toBeUndefined();
    expect(dns.lookupUnavailable("")).toBeUndefined();
    expect(dns.lookupUnavailable("$create")).toBeUndefined();
    expect(dns.unavailable("does-not-exist")).toBe("Missing group");
    expect(dns.lookupUnavailable("does-not-exist")).toBe("Missing group");
    expect(dns.unavailable("g-q9")).toBeUndefined();
    expect(dns.unavailable("g-cf")).toBeUndefined();
    expect(dns.unavailable("g-cf", { crosscheck: true })).toBe("Shares a provider with device DNS");
    expect(dns.unavailable("g-cf", { crosscheck: true, allowPausedGroup: "g-cf" })).toBeUndefined();
    expect(dns.unavailable("g-udp", { crosscheck: true, allowPausedGroup: "g-udp" })).toBe("Requires DoH or DoT");
    expect(dns.unavailable("g-mixed")).toBe("Requires DoH or DoT");
    expect(dns.unavailable("g-edge-only", { crosscheck: true, allowPausedGroup: "g-edge-only" })).toBe("Proxy unavailable to Core");
    expect(dns.unavailable("g-empty")).toBe("No upstreams");
    expect(dns.unavailable("g-missing-up")).toBe("Missing upstream");

    // At the save too: only the independent check needs another provider, and it may keep the group it is paused on.
    expect(dns.validateEncryptedGroup("g-cf")).toBeNull();
    expect(dns.validateEncryptedGroup("g-cf", { crosscheck: true })).toMatch(/^Shares a provider with device DNS\. Choose an independent/);
    expect(dns.validateEncryptedGroup("g-cf", { crosscheck: true, allowPausedGroup: "g-cf" })).toBeNull();
    expect(dns.validateEncryptedGroup("g-q9", { crosscheck: true })).toBeNull();
  });

  it("rejects invalid proposed groups for encrypted, lookup, and independent targets", () => {
    const dns = classifyLiveDnsGroups({ groups, upstreams, proxies, profiles, zones });
    expect(dns.validateProposedGroup({ upstreams: ["udp-1"], proxy: null }, upstreams, { encrypted: true })).toMatch(
      /Requires DoH or DoT.*encrypted upstream group reachable from Core/,
    );
    expect(dns.validateProposedGroup({ upstreams: ["q9-1"], proxy: "px-edge" }, upstreams, { encrypted: true })).toMatch(
      /Proxy unavailable to Core.*encrypted upstream group reachable from Core/,
    );
    expect(dns.validateProposedGroup({ upstreams: ["q9-1"], proxy: "px-edge" }, upstreams, { lookup: true })).toMatch(
      /Proxy unavailable to Core/,
    );
    expect(dns.validateProposedGroup({ upstreams: ["udp-1"], proxy: null }, upstreams, { lookup: true })).toBeNull();
    expect(dns.validateProposedGroup({ upstreams: ["cf-1"], proxy: null }, upstreams, { encrypted: true, independent: true })).toMatch(
      /Shares a provider with device DNS/,
    );
    expect(dns.validateProposedGroup({ upstreams: ["q9-1"], proxy: "px-core" }, upstreams, { encrypted: true, independent: true })).toBeNull();
  });
});

describe("live #1067 cross-check selection preservation and pause recovery", () => {
  it("preserves original cross-check group and clean state across an off -> on round trip without saving", async () => {
    makeCrosscheckScenario();

    renderLive("/settings");
    const toggle = await screen.findByRole("switch", { name: "Cross-check unsigned answers" });
    expect(toggle).toHaveAttribute("aria-checked", "true");
    expect(screen.getByRole("combobox", { name: "Independent upstream group" })).toHaveTextContent("Quad9");
    expect(screen.queryByRole("button", { name: "Apply Changes" })).not.toBeInTheDocument();

    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-checked", "false");
    expect(screen.queryByRole("combobox", { name: "Independent upstream group" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Apply Changes" })).toBeInTheDocument();

    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-checked", "true");
    expect(screen.getByRole("combobox", { name: "Independent upstream group" })).toHaveTextContent("Quad9");
    expect(screen.queryByRole("button", { name: "Apply Changes" })).not.toBeInTheDocument();
  });

  it("keeps a deliberate replacement across a toggle round trip and preserves stored group when saved off", async () => {
    const scenario = makeCrosscheckScenario();

    renderLive("/settings");
    const toggle = await screen.findByRole("switch", { name: "Cross-check unsigned answers" });

    await chooseOption("Independent upstream group", "NextDNS");
    expect(screen.getByRole("combobox", { name: "Independent upstream group" })).toHaveTextContent("NextDNS");
    fireEvent.click(toggle);
    fireEvent.click(toggle);
    expect(screen.getByRole("combobox", { name: "Independent upstream group" })).toHaveTextContent("NextDNS");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(scenario.putSettingsBodies.at(-1)).toEqual({ crosscheck: { group: "nextdns" } });

    // Turning cross-checks off and saving preserves the stored group rather than wiping it.
    fireEvent.click(screen.getByRole("switch", { name: "Cross-check unsigned answers" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(scenario.state().crosscheckEnabled).toBe(false));
    expect(scenario.state().crosscheckGroup).toBe("nextdns");
    expect(scenario.putSettingsBodies.at(-1)).toEqual({ crosscheck: { enabled: null } });

    // From saved-disabled state, turning on, picking a group, then turning off without saving returns clean.
    const disabledToggle = screen.getByRole("switch", { name: "Cross-check unsigned answers" });
    fireEvent.click(disabledToggle);
    await chooseOption("Independent upstream group", "Quad9");
    expect(screen.getByRole("button", { name: "Apply Changes" })).toBeInTheDocument();
    fireEvent.click(disabledToggle);
    expect(screen.queryByRole("button", { name: "Apply Changes" })).not.toBeInTheDocument();
  });

  it("shows paused banner and alert link on forwarding conflict, allows unrelated edits, and clears pause on recovery", async () => {
    const scenario = makeCrosscheckScenario();

    renderLive("/settings");
    await screen.findByRole("switch", { name: "Cross-check unsigned answers" });

    // Introduce conflict via Profiles -> Settings -> Upstream group = Quad9.
    fireEvent.click(screen.getByRole("link", { name: "Profiles" }));
    fireEvent.click(await screen.findByRole("link", { name: /Default/ }));
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    await screen.findByRole("combobox", { name: "Upstream group" });
    await chooseOption("Upstream group", "Quad9");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile saved")).toBeInTheDocument();

    navigateLive("/settings");
    expect(await screen.findByText("Independent checks paused")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /Open alert/i })).toHaveAttribute("href", "/alerts/42");
    expect(screen.getByRole("combobox", { name: "Independent upstream group" })).toHaveTextContent("Quad9");

    // Unrelated edit saves cleanly while paused.
    fireEvent.change(screen.getByLabelText("Checks per minute"), { target: { value: "36" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(scenario.state().dnssecMaxPerMinute).toBe(36));
    expect(scenario.state().alertCount).toBe(1);

    // Move profile back to Cloudflare -> checks resume and alert resolves.
    fireEvent.click(screen.getByRole("link", { name: "Profiles" }));
    fireEvent.click(await screen.findByRole("link", { name: /Default/ }));
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    await screen.findByRole("combobox", { name: "Upstream group" });
    await chooseOption("Upstream group", "Cloudflare");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(scenario.state().profileGroup).toBe("cloudflare"));
    expect(scenario.state().alertState).toBe("resolved");

    navigateLive("/settings");
    await screen.findByRole("switch", { name: "Cross-check unsigned answers" });
    await waitFor(() => expect(screen.queryByText("Independent checks paused")).not.toBeInTheDocument());
    expect(screen.getByRole("combobox", { name: "Independent upstream group" })).toHaveTextContent("Quad9");
  });
});

describe("live #1067 shared DNS group eligibility and inline creation", () => {
  it("explains unavailable and missing groups in settings pickers and rejects an ineligible Core DNS group on save", async () => {
    const store = new NetStore(
      [
        { id: "office-udp-srv", name: "Office resolver", protocol: "udp", ip: "192.168.1.53", port: 53, operator: "office-dns" },
        { id: "q9-srv", name: "Quad9 standalone", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9" },
      ],
      [
        { id: "cloudflare", name: "Cloudflare", preset: { id: "cloudflare", params: {} } },
        { id: "office-udp", name: "Office UDP", upstreams: ["office-udp-srv"] },
        { id: "edge-proxied", name: "Edge proxied", upstreams: ["q9-srv"], proxy: "px-edge" },
        { id: "core-proxied", name: "Core proxied", upstreams: ["q9-srv"], proxy: "px-core" },
      ],
    );
    const proxies: ProxyDef[] = [
      { id: "px-edge", name: "Edge proxy", protocol: "https", address: "192.0.2.11:443", reachable_from: { core: false, edges: "all" } },
      { id: "px-core", name: "Core proxy", protocol: "https", address: "192.0.2.10:443", reachable_from: { core: true, edges: "all" } },
    ];

    const api = mockApi([
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => makeSettingsResponse({ stored: ["dnssec.group"], dnssecGroup: "deleted-group" }),
      },
      { method: "PUT", path: "/settings", body: () => ({}) },
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      { method: "GET", path: "/upstreams/q9-omit/resolved", pure: true, body: () => store.upstreamView("q9-omit") },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: store.allGroups(), next_cursor: null }) },
      { method: "GET", path: "/upstream-groups/g-q9/resolved", pure: true, body: () => store.groupView("g-q9") },
      { method: "GET", path: "/proxies", pure: true, body: () => ({ items: proxies, next_cursor: null }) },
      {
        method: "GET",
        path: "/profiles",
        pure: true,
        body: { items: [{ id: "default", name: "Default", upstream_group: "cloudflare" }], next_cursor: null },
      },
      ...makeEmptyDnssecRoutes(),
    ]);

    const { qc } = renderLive("/settings");
    await screen.findByRole("combobox", { name: "Resolve service hostnames" });

    // Missing saved group in DNSSEC is disabled and explained as "Missing group".
    await openChoice("DNSSEC upstream group");
    expect(await screen.findByRole("option", { name: /deleted-group \(missing\).*Missing group/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
    await closeChoice("DNSSEC upstream group");

    // Core DNS shows unsuitable groups disabled with clear explanations and offers inline creation.
    await openChoice("Resolve service hostnames");
    expect(await screen.findByRole("option", { name: /Office UDP.*Requires DoH or DoT/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
    expect(screen.getByRole("option", { name: /Edge proxied.*Proxy unavailable to Core/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
    expect(screen.getByRole("option", { name: "+ Create upstream group" })).not.toHaveAttribute("aria-disabled", "true");
    await closeChoice("Resolve service hostnames");

    // Cross-check picker explains conflicting, UDP-only, and unreachable groups.
    fireEvent.click(screen.getByRole("switch", { name: "Cross-check unsigned answers" }));
    await openChoice("Independent upstream group");
    expect(await screen.findByRole("option", { name: /Cloudflare.*Shares a provider with device DNS/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
    expect(screen.getByRole("option", { name: /Office UDP.*Requires DoH or DoT/ })).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByRole("option", { name: /Edge proxied.*Proxy unavailable to Core/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
    await closeChoice("Independent upstream group");
    fireEvent.click(screen.getByRole("switch", { name: "Cross-check unsigned answers" }));

    // Selecting a valid Core DNS group, then having its proxy lose Core reachability before save, rejects on save.
    await chooseOption("Resolve service hostnames", "Core proxied");
    expect(screen.getByRole("combobox", { name: "Resolve service hostnames" })).toHaveTextContent("Core proxied");
    const coreProxy = proxies[1];
    if (!coreProxy) throw new Error("expected core proxy");
    proxies[1] = { ...coreProxy, reachable_from: { core: false, edges: "all" } };
    await act(async () => {
      await qc.invalidateQueries({ queryKey: qk.config("proxies") });
    });
    await openChoice("Resolve service hostnames");
    expect(await screen.findByRole("option", { name: /Core proxied.*Proxy unavailable to Core/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
    await closeChoice("Resolve service hostnames");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(
      (await screen.findAllByText(/Proxy unavailable to Core.*encrypted upstream group reachable from Core/i)).length,
    ).toBeGreaterThan(0);
    expect(api.calls.filter((c) => c.method === "PUT" && c.path === "/settings")).toHaveLength(0);
  });

  it("enforces encryption, Core reachability, nested proxy creation, and independence during inline group creation", async () => {
    const store = new NetStore(
      [
        { id: "office-udp-srv", name: "Office resolver", protocol: "udp", ip: "192.168.1.53", port: 53, operator: "office-dns" },
        { id: "q9-srv", name: "Quad9 standalone", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9" },
      ],
      [
        { id: "cloudflare", name: "Cloudflare", preset: { id: "cloudflare", params: {} } },
        { id: "office-udp", name: "Office UDP", upstreams: ["office-udp-srv"] },
      ],
    );
    const proxies: ProxyDef[] = [
      { id: "px-edge", name: "Edge proxy", protocol: "https", address: "192.0.2.11:443", reachable_from: { core: false, edges: "all" } },
      { id: "px-core", name: "Core proxy", protocol: "https", address: "192.0.2.10:443", reachable_from: { core: true, edges: "all" } },
    ];
    const createdProxies: ProxyDef[] = [];
    let savedSettingsPatch: Record<string, unknown> | undefined;

    const api = mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => makeSettingsResponse() },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          savedSettingsPatch = c.body as Record<string, unknown>;
          return makeSettingsResponse({
            version: "v2",
            stored: ["retention.short_term", "crosscheck.enabled", "crosscheck.group"],
            shortTerm: "5d",
            crosscheckEnabled: true,
            crosscheckGroup: "independent-quad9",
          });
        },
      },
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      { method: "GET", path: "/upstreams/q9-omit/resolved", pure: true, body: () => store.upstreamView("q9-omit") },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: store.allGroups(), next_cursor: null }) },
      { method: "GET", path: "/upstream-groups/g-q9/resolved", pure: true, body: () => store.groupView("g-q9") },
      {
        method: "POST",
        path: "/upstream-groups",
        status: 201,
        body: (c: Call) => {
          const g = c.body as Record<string, unknown>;
          store.groups.push(g);
          return { entity: store.group(String(g.id)) ?? g, effects: { none: true } };
        },
      },
      { method: "GET", path: "/proxies", pure: true, body: () => ({ items: proxies, next_cursor: null }) },
      {
        method: "POST",
        path: "/proxies",
        status: 201,
        body: (c: Call) => {
          const p = c.body as ProxyDef;
          createdProxies.push(p);
          proxies.push(p);
          return { id: p.id, entity: p, warnings: [] };
        },
      },
      {
        method: "GET",
        path: "/profiles",
        pure: true,
        body: { items: [{ id: "default", name: "Default", upstream_group: "cloudflare" }], next_cursor: null },
      },
      ...makeEmptyDnssecRoutes(),
    ]);

    const { qc } = renderLive("/settings");
    await screen.findByRole("combobox", { name: "DNSSEC upstream group" });
    fireEvent.change(screen.getByLabelText("Short-term storage"), { target: { value: "5d" } });

    // 1. DNSSEC inline creation rejects UDP-only group without POST /upstream-groups.
    await chooseOption("DNSSEC upstream group", "+ Create upstream group");
    const dialog = await screen.findByRole("dialog", { name: "New upstream group" });
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Invalid audit group" } });
    await chooseOption("Add upstream", /Office resolver/, dialog);
    fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream group" }));
    expect(await within(dialog).findByText(/Requires DoH or DoT.*encrypted upstream group reachable from Core/i)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstream-groups")).toHaveLength(0);

    // 2. Switch to DoT upstream: edge-only proxy is disabled, nested + Create proxy enforces coreRequired.
    fireEvent.click(within(dialog).getByRole("button", { name: "Remove Office resolver" }));
    await chooseOption("Add upstream", /Quad9 standalone/, dialog);
    await openChoice("Outbound proxy", dialog);
    expect(await screen.findByRole("option", { name: /Edge proxy.*Proxy unavailable to Core/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
    await closeChoice("Outbound proxy", dialog);

    await chooseOption("Outbound proxy", "+ Create proxy", dialog);
    const proxyDialog = await screen.findByRole("dialog", { name: "New proxy" });
    expect(within(proxyDialog).queryByRole("switch", { name: "Reachable from Core" })).not.toBeInTheDocument();
    fireEvent.change(within(proxyDialog).getByLabelText("Name"), { target: { value: "Core egress" } });
    fireEvent.change(within(proxyDialog).getByLabelText("IP address and port"), { target: { value: "192.0.2.20:3128" } });
    fireEvent.click(within(proxyDialog).getByRole("button", { name: "Create proxy" }));
    await waitFor(() => expect(createdProxies).toHaveLength(1));
    expect(createdProxies[0]).toMatchObject({
      id: GENERATED_ID,
      reachable_from: { core: true, edges: [] },
    });
    await waitFor(() => expect(within(dialog).getByRole("combobox", { name: "Outbound proxy" })).toHaveTextContent("Core egress"));

    // 3. If the chosen proxy becomes unreachable from Core before submit, inline creation refuses submit.
    const egressIdx = proxies.findIndex((p) => p.name === "Core egress");
    const egressProxy = proxies[egressIdx];
    if (!egressProxy) throw new Error("expected created Core egress proxy");
    proxies[egressIdx] = { ...egressProxy, reachable_from: { core: false, edges: [] } };
    await act(async () => {
      await qc.invalidateQueries({ queryKey: qk.config("proxies") });
    });
    expect(await within(dialog).findByText("Proxy unavailable to Core")).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream group" }));
    expect(
      await within(dialog).findByText(/Proxy unavailable to Core.*encrypted upstream group reachable from Core/i),
    ).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstream-groups")).toHaveLength(0);

    // Cancel keeps parent selection and draft intact.
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New upstream group" })).not.toBeInTheDocument());
    expect(screen.getByRole("combobox", { name: "DNSSEC upstream group" })).toHaveTextContent("Cloudflare");
    expect(screen.getByLabelText<HTMLInputElement>("Short-term storage").value).toBe("5d");

    // 4. Cross-check inline creation rejects conflicting Cloudflare preset and accepts independent Quad9 preset.
    fireEvent.click(screen.getByRole("switch", { name: "Cross-check unsigned answers" }));
    await chooseOption("Independent upstream group", "+ Create upstream group");
    const ccDialog = await screen.findByRole("dialog", { name: "New upstream group" });
    fireEvent.change(within(ccDialog).getByLabelText("Name"), { target: { value: "Conflicting CF" } });
    await chooseOption("Preset", "Cloudflare", ccDialog);
    fireEvent.click(within(ccDialog).getByRole("button", { name: "Create upstream group" }));
    expect(await within(ccDialog).findByText(/Shares a provider with device DNS/i)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstream-groups")).toHaveLength(0);

    fireEvent.change(within(ccDialog).getByLabelText("Name"), { target: { value: "Independent Quad9" } });
    await chooseOption("Preset", "Quad9", ccDialog);
    fireEvent.click(within(ccDialog).getByRole("button", { name: "Create upstream group" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New upstream group" })).not.toBeInTheDocument());
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstream-groups")).toHaveLength(1);
    expect(screen.getByRole("combobox", { name: "Independent upstream group" })).toHaveTextContent("Independent Quad9");
    expect(screen.getByLabelText<HTMLInputElement>("Short-term storage").value).toBe("5d");

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(savedSettingsPatch).toBeDefined());
    expect(savedSettingsPatch).toEqual({
      retention: { short_term: "5d" },
      crosscheck: { enabled: true, group: createdId(api.calls, "/upstream-groups") },
    });
  });

  it("keeps inline group creation submit disabled until required eligibility queries load", async () => {
    let resolveProfiles!: (val: unknown) => void;
    const profilesDeferred = new Promise((resolve) => {
      resolveProfiles = resolve;
    });
    const store = new NetStore([], [{ id: "cloudflare", name: "Cloudflare", preset: { id: "cloudflare", params: {} } }]);

    const api = mockApi([
      { method: "GET", path: "/settings", pure: true, body: makeSettingsResponse() },
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      { method: "GET", path: "/upstreams/q9-omit/resolved", pure: true, body: () => store.upstreamView("q9-omit") },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: store.allGroups(), next_cursor: null }) },
      { method: "GET", path: "/upstream-groups/g-q9/resolved", pure: true, body: () => store.groupView("g-q9") },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: () => profilesDeferred },
      ...makeEmptyDnssecRoutes(),
    ]);

    renderLive("/settings");
    fireEvent.click(await screen.findByRole("switch", { name: "Cross-check unsigned answers" }));
    await chooseOption("Independent upstream group", "+ Create upstream group");
    const dialog = await screen.findByRole("dialog", { name: "New upstream group" });
    const submitBtn = within(dialog).getByRole("button", { name: "Create upstream group" });
    expect(submitBtn).toBeDisabled();

    resolveProfiles({ items: [{ id: "default", name: "Default", upstream_group: "cloudflare" }], next_cursor: null });
    await waitFor(() => expect(submitBtn).not.toBeDisabled());

    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Conflicting CF" } });
    await chooseOption("Preset", "Cloudflare", dialog);
    fireEvent.click(submitBtn);
    expect(await within(dialog).findByText(/Shares a provider with device DNS/i)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstream-groups")).toHaveLength(0);
  });

  it("applies shared lookup and encrypted eligibility plus Core proxy checks in lookup provider editors", async () => {
    const upstreams: UpstreamDef[] = [
      { id: "cf-1", name: "Cloudflare 1", protocol: "dot", ip: "1.1.1.1", port: 853, tls_host: "one.one.one.one", operator: "cloudflare" },
      { id: "udp-1", name: "LAN UDP", protocol: "udp", ip: "192.168.1.53", port: 53, operator: "office-dns" },
    ];
    const proxies: ProxyDef[] = [
      { id: "px-core", name: "Core proxy", protocol: "https", address: "192.0.2.10:443", reachable_from: { core: true, edges: "all" } },
      { id: "px-edge", name: "Edge proxy", protocol: "https", address: "192.0.2.11:443", reachable_from: { core: false, edges: "all" } },
    ];
    const groups: UpstreamGroupDef[] = [
      { id: "g-cf", name: "Cloudflare", upstreams: ["cf-1"] },
      { id: "g-udp", name: "Office UDP", upstreams: ["udp-1"] },
      { id: "g-edge", name: "Edge proxied", upstreams: ["cf-1"], proxy: "px-edge" },
    ];

    mockApi([
      { method: "GET", path: "/lookup-providers", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/lookup-modules",
        pure: true,
        body: [
          { id: "dns", title: "DNS resolver", presets: [] },
          { id: "http_json", title: "HTTP JSON", presets: [] },
        ],
      },
      { method: "GET", path: "/upstreams", pure: true, body: { items: upstreams, next_cursor: null } },
      { method: "GET", path: "/upstream-groups", pure: true, body: { items: groups, next_cursor: null } },
      { method: "GET", path: "/proxies", pure: true, body: { items: proxies, next_cursor: null } },
      { method: "GET", path: "/bundles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
    ]);

    renderLive("/lookup-providers");
    fireEvent.click(await screen.findByRole("link", { name: /New lookup provider/i }));
    const dialog = await screen.findByRole("dialog");

    // 1. DNS lookup picker allows plain UDP groups, disables Core-unreachable groups, and offers inline creation.
    await openChoice("Upstream group", dialog);
    expect(await screen.findByRole("option", { name: "Office UDP" })).not.toHaveAttribute("aria-disabled", "true");
    expect(screen.getByRole("option", { name: /Edge proxied.*Proxy unavailable to Core/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
    expect(screen.getByRole("option", { name: "+ Create upstream group" })).not.toHaveAttribute("aria-disabled", "true");
    await closeChoice("Upstream group", dialog);

    // 2. HTTP JSON lookup: proxy picker enforces Core reachability, and DNS group picker enforces encrypted + Core reachability.
    await chooseOption("Module", /HTTP JSON API/, dialog);
    await openChoice("Outbound proxy", dialog);
    expect(await screen.findByRole("option", { name: "Core proxy" })).not.toHaveAttribute("aria-disabled", "true");
    expect(screen.getByRole("option", { name: /Edge proxy.*Proxy unavailable to Core/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
    await closeChoice("Outbound proxy", dialog);

    await openChoice("DNS group", dialog);
    expect(await screen.findByRole("option", { name: "Cloudflare" })).not.toHaveAttribute("aria-disabled", "true");
    expect(screen.getByRole("option", { name: /Office UDP.*Requires DoH or DoT/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
    expect(screen.getByRole("option", { name: /Edge proxied.*Proxy unavailable to Core/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
    expect(screen.getByRole("option", { name: "+ Create upstream group" })).not.toHaveAttribute("aria-disabled", "true");
  });

  it("applies Core encryption and proxy reachability checks when editing a group used by Core DNS/DNSSEC", async () => {
    const store = new NetStore(
      [
        { id: "cf-1", name: "Cloudflare 1", protocol: "dot", ip: "1.1.1.1", port: 853, tls_host: "one.one.one.one", operator: "cloudflare" },
        { id: "udp-1", name: "LAN UDP", protocol: "udp", ip: "192.168.1.53", port: 53, operator: "office-dns" },
      ],
      [{ id: "cloudflare", name: "Cloudflare", upstreams: ["cf-1"] }],
    );
    const proxies: ProxyDef[] = [
      { id: "px-core", name: "Core proxy", protocol: "https", address: "192.0.2.10:443", reachable_from: { core: true, edges: "all" } },
      { id: "px-edge", name: "Edge proxy", protocol: "https", address: "192.0.2.11:443", reachable_from: { core: false, edges: "all" } },
    ];

    mockApi([
      { method: "GET", path: "/settings", pure: true, body: makeSettingsResponse() },
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      { method: "GET", path: "/upstreams/q9-omit/resolved", pure: true, body: () => store.upstreamView("q9-omit") },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: store.allGroups(), next_cursor: null }) },
      { method: "GET", path: "/upstream-groups/g-q9/resolved", pure: true, body: () => store.groupView("g-q9") },
      { method: "GET", path: "/proxies", pure: true, body: { items: proxies, next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstream-groups/cloudflare/health", pure: true, body: { group_id: "cloudflare", sender: "core", strategy: "fastest", members: [] } },
    ]);

    renderLive("/upstream-groups/cloudflare");
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    await screen.findByRole("combobox", { name: "Outbound proxy" });

    // Edge-only proxy is disabled because Cloudflare group is used by DNSSEC audit.
    await openChoice("Outbound proxy");
    expect(await screen.findByRole("option", { name: /Edge proxy.*Proxy unavailable to Core/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
    expect(screen.getByRole("option", { name: "Core proxy" })).not.toHaveAttribute("aria-disabled", "true");
    await closeChoice("Outbound proxy");

    // Adding a plain UDP upstream surfaces the encrypted-group requirement immediately.
    await chooseOption("Add upstream", /LAN UDP/);
    expect(await screen.findByText("Requires DoH or DoT")).toBeInTheDocument();
  });
});

describe("live #1067 upstream provider identity", () => {
  it("hides editable DNS provider on preset upstreams and omits operator when editing or creating presets", async () => {
    const { createdBodies, updatedBodies } = mockUpstreamIdentityEnv([
      {
        id: "q9-preset",
        name: "Quad9 Preset",
        preset: { id: "quad9", params: { transport: "dot", address: "v4a" } },
      },
    ]);

    renderLive("/upstreams");
    await screen.findByText("Quad9 Preset");

    // Existing preset hides DNS provider and omits operator on save.
    fireEvent.click(screen.getByRole("link", { name: /Quad9 Preset/ }));
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    await screen.findByLabelText("Name");
    expect(screen.queryByLabelText("DNS provider")).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Quad9 Primary" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(updatedBodies).toHaveLength(1));
    expect(updatedBodies[0]).not.toHaveProperty("operator");
    expect(updatedBodies[0]).toMatchObject({ id: "q9-preset", name: "Quad9 Primary", preset: { id: "quad9" } });

    // New upstream dialog hides DNS provider for a preset and omits operator.
    fireEvent.click(screen.getByRole("link", { name: /New upstream/i }));
    const dialog = await screen.findByRole("dialog", { name: "New upstream" });
    await chooseOption("Preset", "Quad9", dialog);
    expect(within(dialog).queryByLabelText("DNS provider")).not.toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Quad9 Secondary" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream" }));
    await waitFor(() => expect(createdBodies).toHaveLength(1));
    expect(createdBodies[0]).not.toHaveProperty("operator");
    expect(createdBodies[0]).toMatchObject({ preset: { id: "quad9" } });
  });

  it("offers only valid names for a new DNS provider in UpstreamSettingsForm", async () => {
    const { updatedBodies } = mockUpstreamIdentityEnv([
      {
        id: "q9-preset",
        name: "Quad9 Preset",
        preset: { id: "quad9", params: { transport: "dot", address: "v4a" } },
      },
    ]);

    renderLive("/upstreams/q9-preset");
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    await screen.findByLabelText("Name");

    // Switching Preset -> Custom preserves the preset's effective operator until edited or cleared.
    await chooseOption("Preset", "Custom (no preset)");
    const provider = await screen.findByRole("combobox", { name: "DNS provider" });
    expect(provider).toHaveTextContent("quad9");

    // A name that can't be one is not offered.
    fireEvent.click(provider);
    const search = screen.getByRole("combobox", { name: "Search DNS providers" });
    fireEvent.change(search, { target: { value: "bad provider" } });
    expect(await screen.findByText("No matching DNS providers")).toBeInTheDocument();
    expect(screen.queryByRole("option")).not.toBeInTheDocument();

    // A valid mixed-case name normalizes to lowercase and saves cleanly.
    fireEvent.change(search, { target: { value: "Office-DNS" } });
    fireEvent.click(await screen.findByRole("option", { name: "+ Add “office-dns”" }));
    expect(provider).toHaveTextContent("office-dns");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(updatedBodies).toHaveLength(1));
    expect(updatedBodies[0]).toMatchObject({ id: "q9-preset", preset: null, operator: "office-dns" });
  });

  it("explains why DNS provider identity matters and reuses custom and preset names case-insensitively", async () => {
    const { createdBodies } = mockUpstreamIdentityEnv([]);

    renderLive("/upstreams");
    fireEvent.click(await screen.findByRole("link", { name: /New upstream/i }));
    const dialog = await screen.findByRole("dialog", { name: "New upstream" });

    // The help explains why identity matters.
    const helpBtn = within(dialog).getByRole("button", { name: "Help for DNS provider" });
    fireEvent.click(helpBtn);
    expect(await screen.findByText(/avoid asking a DNS provider to double-check its own answers/i)).toBeInTheDocument();
    fireEvent.click(helpBtn);

    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Office resolver" } });
    await chooseOption("Protocol", "Plain DNS (UDP)", dialog);
    fireEvent.change(within(dialog).getByLabelText("IP address"), { target: { value: "192.168.1.53" } });

    // A provider is required.
    fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream" }));
    expect(await within(dialog).findAllByText("Enter a value for DNS provider.")).toHaveLength(1);
    expect(createdBodies).toHaveLength(0);

    // Mixed-case existing preset provider matches case-insensitively without offering a duplicate new name.
    const provider = within(dialog).getByRole("combobox", { name: "DNS provider" });
    fireEvent.click(provider);
    const search = screen.getByRole("combobox", { name: "Search DNS providers" });
    fireEvent.change(search, { target: { value: "Cloudflare" } });
    expect(await screen.findByRole("option", { name: "cloudflare" })).toBeInTheDocument();
    expect(screen.getAllByRole("option")).toHaveLength(1);

    // New mixed-case name normalizes to lowercase and saves cleanly.
    fireEvent.change(search, { target: { value: "Office-DNS" } });
    fireEvent.click(await screen.findByRole("option", { name: "+ Add “office-dns”" }));
    expect(provider).toHaveTextContent("office-dns");
    fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream" }));
    await waitFor(() => expect(createdBodies).toHaveLength(1));
    expect(createdBodies[0]).toMatchObject({
      id: GENERATED_ID,
      operator: "office-dns",
      protocol: "udp",
      ip: "192.168.1.53",
    });

    // Reopening New upstream suggests the saved custom name case-insensitively without offering a duplicate.
    fireEvent.click(screen.getByRole("link", { name: /New upstream/i }));
    const reuseDialog = await screen.findByRole("dialog", { name: "New upstream" });
    fireEvent.click(within(reuseDialog).getByRole("combobox", { name: "DNS provider" }));
    fireEvent.change(screen.getByRole("combobox", { name: "Search DNS providers" }), { target: { value: "OFFICE-DNS" } });
    expect(await screen.findByRole("option", { name: "office-dns" })).toBeInTheDocument();
    expect(screen.getAllByRole("option")).toHaveLength(1);
  });
});

describe("live upstream port validation (#1510)", () => {
  const PORT_ERROR = "Enter a port from 1 to 65535.";
  const previewCount = (calls: Call[]) =>
    calls.filter((c) => c.method === "POST" && c.path === "/upstream-drafts/resolve").length;

  it("rejects blank, fractional, zero and oversized ports in UpstreamSettingsForm without calling Core", async () => {
    const { updatedBodies, api } = mockUpstreamIdentityEnv([
      {
        id: "q9-preset",
        name: "Quad9 Preset",
        preset: { id: "quad9", params: { transport: "dot", address: "v4a" } },
      },
    ]);

    renderLive("/upstreams/q9-preset");
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    const portInput = await screen.findByLabelText<HTMLInputElement>("Port");
    await waitFor(() => expect(portInput.value).toBe("853"));

    for (const value of ["", "1.5", "0", "70000"]) {
      const before = previewCount(api.calls);
      fireEvent.change(portInput, { target: { value } });
      // The preset preview is not asked to resolve an invalid port.
      expect(await screen.findAllByText(PORT_ERROR)).toHaveLength(1);
      expect(previewCount(api.calls)).toBe(before);
      fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
      expect(await screen.findAllByText(PORT_ERROR)).toHaveLength(1);
      expect(updatedBodies).toHaveLength(0);
    }

    // Resetting the port inherits the preset default and previews again.
    const before = previewCount(api.calls);
    fireEvent.click(screen.getByRole("button", { name: "Reset Port to default" }));
    await waitFor(() => expect(previewCount(api.calls)).toBe(before + 1));
    expect(screen.queryByText(PORT_ERROR)).not.toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Port").value).toBe("853");
    const resetPreview = api.calls.filter((c) => c.method === "POST" && c.path === "/upstream-drafts/resolve").at(-1);
    expect(resetPreview?.body).not.toHaveProperty("port");

    // The upper bound is valid.
    fireEvent.change(screen.getByLabelText("Port"), { target: { value: "65535" } });
    await waitFor(() => expect(previewCount(api.calls)).toBe(before + 2));
    expect(screen.queryByText(PORT_ERROR)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(updatedBodies).toHaveLength(1));
    expect(updatedBodies[0]).toMatchObject({ id: "q9-preset", preset: { id: "quad9" }, port: 65535 });
  });

  it("marks only settings that differ from the saved upstream, until the change is cancelled", async () => {
    mockUpstreamIdentityEnv([
      {
        id: "q9-preset",
        name: "Quad9 Preset",
        preset: { id: "quad9", params: { transport: "dot", address: "v4a" } },
        port: 8853,
      },
    ]);
    renderLive("/upstreams/q9-preset/settings");
    const port = await screen.findByLabelText<HTMLInputElement>("Port");
    expect(port.value).toBe("8853");
    expect(port).not.toHaveAttribute("data-edited");

    fireEvent.change(port, { target: { value: "8854" } });
    expect(port).toHaveAttribute("data-edited");
    expect(screen.getByLabelText("IP address")).not.toHaveAttribute("data-edited");
    fireEvent.click(screen.getByRole("button", { name: "Reset Port to default" }));
    expect(port).toHaveAttribute("data-edited");

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(port.value).toBe("8853");
    expect(port).not.toHaveAttribute("data-edited");
  });

  it("rejects invalid ports in the New upstream dialog and keeps a valid or omitted port", async () => {
    const { createdBodies, api } = mockUpstreamIdentityEnv([]);

    renderLive("/upstreams");
    fireEvent.click(await screen.findByRole("link", { name: /New upstream/i }));
    const dialog = await screen.findByRole("dialog", { name: "New upstream" });
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Quad9 Secondary" } });

    // A custom upstream with a blank or oversized port is refused locally.
    await typeChoice("DNS provider", "office-dns", dialog);
    fireEvent.change(within(dialog).getByLabelText("IP address"), { target: { value: "192.168.1.53" } });
    for (const value of ["", "70000"]) {
      fireEvent.change(within(dialog).getByLabelText("Port"), { target: { value } });
      fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream" }));
      expect(await within(dialog).findAllByText(PORT_ERROR)).toHaveLength(1);
      expect(createdBodies).toHaveLength(0);
    }

    // A preset starts from its own default port.
    await chooseOption("Preset", "Quad9", dialog);
    await waitFor(() => expect(within(dialog).getByLabelText<HTMLInputElement>("Port").value).toBe("853"));
    expect(within(dialog).queryByText(PORT_ERROR)).not.toBeInTheDocument();

    for (const value of ["", "1.5", "0", "70000"]) {
      const before = previewCount(api.calls);
      fireEvent.change(within(dialog).getByLabelText("Port"), { target: { value } });
      expect(await within(dialog).findAllByText(PORT_ERROR)).toHaveLength(1);
      expect(previewCount(api.calls)).toBe(before);
      fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream" }));
      expect(await within(dialog).findAllByText(PORT_ERROR)).toHaveLength(1);
      expect(createdBodies).toHaveLength(0);
    }

    // The lower bound is valid.
    const before = previewCount(api.calls);
    fireEvent.change(within(dialog).getByLabelText("Port"), { target: { value: "1" } });
    await waitFor(() => expect(previewCount(api.calls)).toBe(before + 1));
    expect(within(dialog).queryByText(PORT_ERROR)).not.toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream" }));
    await waitFor(() => expect(createdBodies).toHaveLength(1));
    expect(createdBodies[0]).toMatchObject({ preset: { id: "quad9" }, port: 1 });
  });
});

describe("an upstream's preset problem", () => {
  const GONE = 'module "upstream" has no preset "gone"';
  it("belongs to the preset it was met with, not to the one chosen instead", async () => {
    const stored = { id: "u-old", name: "Old", preset: { id: "gone", params: {} } };
    const saved: Call[] = [];
    const save = (c: Call) => {
      saved.push(c);
      return { id: "u-old", entity: c.body, warnings: [] };
    };
    mockApi([
      { method: "GET", path: "/upstreams", pure: true, body: { items: [{ ...stored, protocol: "dot", ip: "192.0.2.1", port: 853 }], next_cursor: null } },
      { method: "GET", path: "/upstreams/u-old/resolved", pure: true, body: { stored, effective: stored, inherited: {}, provenance: {}, chain: [], preset_problem: GONE } },
      { method: "GET", path: "/upstreams/u-old/health", pure: true, body: { upstream_id: "u-old", sender: "core", paths: [] } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      // The new preset's preview never arrives.
      { method: "POST", path: "/upstream-drafts/resolve", body: () => new Promise(() => undefined) },
      { method: "PUT", path: "/upstreams/u-old", body: save },
    ]);
    renderLive("/upstreams/u-old/settings");
    expect(await screen.findByText("Preset problem")).toBeInTheDocument();
    await chooseOption("Preset", /Quad9/);
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(saved).toHaveLength(1));
    expect(saved[0]?.body).toMatchObject({ preset: { id: "quad9" } });
  });
});

describe("live #1333 upstreams and upstream groups parity", () => {
  it("offers only Fastest and Failover strategies, renders oneOf/const address options with defaults, and preserves overrides and excluded members across same-preset parameter changes", async () => {
    const store = new NetStore(
      [
        { id: "q9-omit", name: "Quad9 Omitted Params", preset: { id: "quad9", params: {} } },
      ],
      [
        { id: "g-q9", name: "Quad9 Group", preset: { id: "quad9", params: { transport: "dot" } }, exclude: ["v6b"] },
      ],
    );
    const trustStores = [{ id: "corp-ca", name: "Corp CA", mozilla_roots: true, pem: "" }];
    const savedUpstreams: Record<string, unknown>[] = [];
    const savedGroups: Record<string, unknown>[] = [];

    mockApi([
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      { method: "GET", path: "/upstreams/q9-omit/resolved", pure: true, body: () => store.upstreamView("q9-omit") },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: store.allGroups(), next_cursor: null }) },
      { method: "GET", path: "/upstream-groups/g-q9/resolved", pure: true, body: () => store.groupView("g-q9") },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: trustStores, next_cursor: null } },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/settings", pure: true, body: makeSettingsResponse() },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      { method: "GET", path: "/upstreams/q9-omit/health", pure: true, body: { upstream_id: "q9-omit", sender: "core", paths: [] } },
      { method: "GET", path: "/upstream-groups/g-q9/health", pure: true, body: { group_id: "g-q9", sender: "core", strategy: "fastest", members: [] } },
      {
        method: "PUT",
        path: "/upstreams/q9-omit",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          savedUpstreams.push(body);
          store.upstreams = store.upstreams.map((u) => (u.id === "q9-omit" ? body : u));
          return { id: "q9-omit", entity: store.upstream("q9-omit") ?? body, warnings: [] };
        },
      },
      {
        method: "PUT",
        path: "/upstream-groups/g-q9",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          savedGroups.push(body);
          store.groups = store.groups.map((g) => (g.id === "g-q9" ? body : g));
          return { id: "g-q9", entity: store.group("g-q9") ?? body, warnings: [] };
        },
      },
    ]);

    // 1. Upstream editor: schema oneOf/const renders Address as a Choice with descriptions and defaults omitted params.
    renderLive("/upstreams/q9-omit/settings");
    const addrCombo = await screen.findByRole("combobox", { name: "Address" });
    expect(addrCombo).toHaveTextContent(/V4A — The first IPv4 address\./);
    expect(screen.getByRole("combobox", { name: "Transport" })).toHaveTextContent("DNS over TLS (DoT)");

    // Add custom overrides (trust store, custom port, custom TLS hostname), then change same-preset address and transport.
    await chooseOption("Trust store", "Corp CA");
    fireEvent.change(screen.getByLabelText("Port"), { target: { value: "8853" } });
    fireEvent.change(screen.getByLabelText("TLS hostname"), { target: { value: "custom.quad9.net" } });
    await chooseOption("Address", /V4B — The second IPv4 address\./);
    await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>("IP address").value).toBe("149.112.112.112"));
    expect(screen.getByLabelText<HTMLInputElement>("Port").value).toBe("8853");
    expect(screen.getByLabelText<HTMLInputElement>("TLS hostname").value).toBe("custom.quad9.net");
    expect(screen.getByRole("combobox", { name: "Trust store" })).toHaveTextContent("Corp CA");

    // Switching transport dot -> doh -> dot drops stale DoH path while keeping applicable overrides.
    await chooseOption("Transport", "DNS over HTTPS (DoH)");
    fireEvent.change(await screen.findByLabelText("DoH path"), { target: { value: "/custom-doh" } });
    await chooseOption("Transport", "DNS over TLS (DoT)");
    expect(screen.queryByLabelText("DoH path")).not.toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Port").value).toBe("8853");
    expect(screen.getByRole("combobox", { name: "Trust store" })).toHaveTextContent("Corp CA");

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(savedUpstreams).toHaveLength(1));
    expect(savedUpstreams[0]).toMatchObject({
      preset: { id: "quad9", params: { transport: "dot", address: "v4b" } },
      port: 8853,
      tls_host: "custom.quad9.net",
      trust_store: "corp-ca",
    });
    expect(savedUpstreams[0]).not.toHaveProperty("path");

    // 2. Group editor: only Fastest and Failover strategies exist, and same-preset param change preserves exclude.
    navigateLive("/upstream-groups/g-q9/settings");
    await screen.findByRole("combobox", { name: "Selection strategy" });
    await openChoice("Selection strategy");
    expect(screen.getByRole("option", { name: "Fastest" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "Failover (in order)" })).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: /Round-robin/i })).not.toBeInTheDocument();
    await closeChoice("Selection strategy");

    const v6bSwitch = await screen.findByRole("switch", { name: /V6B/i });
    expect(v6bSwitch).toHaveAttribute("aria-checked", "false");
    await chooseOption("Transport", "DNS over HTTPS (DoH)");
    await waitFor(() => expect(screen.getByRole("switch", { name: /V6B.*DoH/i })).toHaveAttribute("aria-checked", "false"));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(savedGroups).toHaveLength(1));
    expect(savedGroups[0]).toMatchObject({
      preset: { id: "quad9", params: { transport: "doh" } },
      exclude: ["v6b"],
    });
  });

  it("keeps what the upstream sets itself when its preset is removed, not the preset's values", async () => {
    const own = {
      port: 8443,
      tls_host: "dns.example.net",
      path: "/own",
      trust_store: "corp-ca",
      block_page_ips: ["192.0.2.9"],
    };
    const store = new NetStore(
      [{ id: "q9-doh", name: "Quad9 DoH", preset: { id: "quad9", params: { transport: "doh", address: "v4a" } }, ...own }],
      [],
    );
    const puts: unknown[] = [];
    mockApi([
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      { method: "GET", path: "/upstreams/q9-doh/resolved", pure: true, body: () => store.upstreamView("q9-doh") },
      { method: "GET", path: "/upstream-groups", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/trust-stores",
        pure: true,
        body: { items: [{ id: "corp-ca", name: "Corp CA", mozilla_roots: true, pem: "" }], next_cursor: null },
      },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      { method: "GET", path: "/upstreams/q9-doh/health", pure: true, body: { upstream_id: "q9-doh", sender: "core", paths: [] } },
      { method: "POST", path: "/upstream-drafts/resolve", body: () => new Promise(() => {}) },
      {
        method: "PUT",
        path: "/upstreams/q9-doh",
        body: (c: Call) => {
          puts.push(c.body);
          return { id: "q9-doh", entity: c.body, warnings: [] };
        },
      },
    ]);
    renderLive("/upstreams/q9-doh/settings");
    await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>("Port").value).toBe("8443"));
    // An edit counts also before Core has answered with what it makes of it.
    fireEvent.change(screen.getByLabelText("TLS hostname"), { target: { value: "edited.example.net" } });
    await chooseOption("Preset", "Custom (no preset)");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(puts).toHaveLength(1));
    // The address and the provider come from the preset; the rest is its own.
    expect(puts[0]).toMatchObject({ preset: null, protocol: "doh", ip: "9.9.9.9", operator: "quad9", ...own, tls_host: "edited.example.net" });
  });

  it("preserves effective port, hostname, path, and operator on preset detach, clears hidden fields on protocol changes, and reloads identically in both upstream editors", async () => {
    const store = new NetStore(
      [
        {
          id: "q9-doh",
          name: "Quad9 DoH",
          preset: { id: "quad9", params: { transport: "doh", address: "v4a" } },
        },
      ],
      [],
    );
    const trustStores = [{ id: "corp-ca", name: "Corp CA", mozilla_roots: true, pem: "" }];
    const putBodies: Record<string, unknown>[] = [];
    const postBodies: Record<string, unknown>[] = [];

    const makeRoutes = (): Route[] => [
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      { method: "GET", path: "/upstream-groups", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: trustStores, next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      { method: "GET", path: "/upstreams/q9-doh/health", pure: true, body: { upstream_id: "q9-doh", sender: "core", paths: [] } },
      {
        method: "PUT",
        path: "/upstreams/q9-doh",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          putBodies.push(body);
          store.upstreams = store.upstreams.map((u) => (u.id === "q9-doh" ? body : u));
          return { id: "q9-doh", entity: store.upstream("q9-doh") ?? body, warnings: [] };
        },
      },
      {
        method: "POST",
        path: "/upstreams",
        status: 201,
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          postBodies.push(body);
          store.upstreams = [...store.upstreams, body];
          return { id: String(body.id), entity: store.upstream(String(body.id)) ?? body, warnings: [] };
        },
      },
    ];

    // 1. UpstreamSettingsForm: preset-backed DoH -> protocol override to DoT updates port 443 -> 853, sends path: null, refreshes preview.
    const api = mockApi(makeRoutes());
    const first = renderLive("/upstreams/q9-doh/settings");
    await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>("Port").value).toBe("443"));
    expect(screen.getByLabelText<HTMLInputElement>("DoH path").value).toBe("/dns-query");

    await chooseOption("Protocol", "DNS over TLS (DoT)");
    expect(screen.getByLabelText<HTMLInputElement>("Port").value).toBe("853");
    expect(screen.queryByLabelText("DoH path")).not.toBeInTheDocument();
    await waitFor(() =>
      expect(
        api.calls.some(
          (c) =>
            c.method === "POST" &&
            c.path === "/upstream-drafts/resolve" &&
            (c.body as Record<string, unknown>).path === null &&
            (c.body as Record<string, unknown>).protocol === "dot",
        ),
      ).toBe(true),
    );

    // Cancel and detach Quad9 DoH preset -> Custom: preserves 443, dns.quad9.net, /dns-query, quad9, saves, and reloads with 443!
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>("Port").value).toBe("443"));
    await chooseOption("Preset", "Custom (no preset)");
    expect(screen.getByLabelText<HTMLInputElement>("Port").value).toBe("443");
    expect(screen.getByLabelText<HTMLInputElement>("IP address").value).toBe("9.9.9.9");
    expect(screen.getByLabelText<HTMLInputElement>("TLS hostname").value).toBe("dns.quad9.net");
    expect(screen.getByLabelText<HTMLInputElement>("DoH path").value).toBe("/dns-query");
    expect(screen.getByRole("combobox", { name: "DNS provider" })).toHaveTextContent("quad9");

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putBodies).toHaveLength(1));
    expect(putBodies[0]).toMatchObject({
      id: "q9-doh",
      preset: null,
      protocol: "doh",
      ip: "9.9.9.9",
      port: 443,
      tls_host: "dns.quad9.net",
      path: "/dns-query",
      operator: "quad9",
    });

    // Reload from store: effective port stays 443 (never fell back to Core's 853 default).
    first.unmount();
    mockApi(makeRoutes());
    renderLive("/upstreams/q9-doh/settings");
    await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>("Port").value).toBe("443"));
    expect(screen.getByLabelText<HTMLInputElement>("TLS hostname").value).toBe("dns.quad9.net");
    expect(screen.getByLabelText<HTMLInputElement>("DoH path").value).toBe("/dns-query");

    // 2. NewUpstreamDialog: select Quad9 DoH, set trust store, detach to Custom, then switch DoH -> UDP -> clears path/tls_host/trust_store and sets port 53.
    navigateLive("/upstreams");
    fireEvent.click(await screen.findByRole("link", { name: /New upstream/i }));
    const dialog = await screen.findByRole("dialog", { name: "New upstream" });
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Detached LAN" } });
    await chooseOption("Preset", "Quad9", dialog);
    await chooseOption("Transport", "DNS over HTTPS (DoH)", dialog);
    await waitFor(() => expect(within(dialog).getByLabelText<HTMLInputElement>("Port").value).toBe("443"));
    await chooseOption("Trust store", "Corp CA", dialog);
    await chooseOption("Preset", "Custom (no preset)", dialog);
    expect(within(dialog).getByLabelText<HTMLInputElement>("Port").value).toBe("443");
    expect(within(dialog).getByLabelText<HTMLInputElement>("DoH path").value).toBe("/dns-query");
    expect(within(dialog).getByRole("combobox", { name: "Trust store" })).toHaveTextContent("Corp CA");

    await chooseOption("Protocol", "Plain DNS (UDP)", dialog);
    expect(within(dialog).getByLabelText<HTMLInputElement>("Port").value).toBe("53");
    expect(within(dialog).queryByLabelText("DoH path")).not.toBeInTheDocument();
    expect(within(dialog).queryByLabelText("TLS hostname")).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("combobox", { name: "Trust store" })).not.toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText("IP address"), { target: { value: "192.168.1.53" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream" }));
    await waitFor(() => expect(postBodies).toHaveLength(1));
    expect(postBodies[0]).toMatchObject({
      id: GENERATED_ID,
      preset: null,
      protocol: "udp",
      ip: "192.168.1.53",
      port: 53,
      operator: "quad9",
    });
    expect(postBodies[0]).not.toHaveProperty("path");
    expect(postBodies[0]).not.toHaveProperty("tls_host");
    expect(postBodies[0]).not.toHaveProperty("trust_store");
  });

  it("detects concurrent upstream and group edits, protects unassigned system groups, tracks Core references loading/failure/retry/direct-lookup deps, and ignores proxied lookup dns_group", async () => {
    const store = new NetStore(
      [
        { id: "u-custom", name: "Custom DoT", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9" },
      ],
      [
        { id: "cloudflare", name: "Cloudflare", system: true, upstreams: ["u-custom"] },
        { id: "g-edit", name: "Editable Group", upstreams: ["u-custom"] },
      ],
    );
    let resolveRefs!: (val: unknown) => void;
    let refsMode: "pending" | "error" | "used" | "unused" = "pending";
    const pendingRefs = new Promise((resolve) => {
      resolveRefs = resolve;
    });
    const upstreamPuts: Record<string, unknown>[] = [];
    const groupPuts: Record<string, unknown>[] = [];
    const deletedGroups: string[] = [];

    // Unit verify groupConsumerRequirements includes active direct HTTP lookup dns_group and ignores proxied HTTP lookup dns_group.
    const directHttpLookup: LookupProviderDef = { id: "lp-direct", name: "Direct Intel", module: "http_json", dns_group: "g-edit" };
    const proxiedHttpLookup: LookupProviderDef = { id: "lp-proxied", name: "Proxied Intel", module: "http_json", proxy: "px-1", dns_group: "g-edit" };
    const reqsDirect = groupConsumerRequirements("g-edit", { profiles: [], zones: [], lookups: [directHttpLookup], edges: [] });
    expect(reqsDirect.requiresCore).toBe(true);
    expect(reqsDirect.requiresEncrypted).toBe(true);
    const reqsProxiedOnly = groupConsumerRequirements("g-edit", { profiles: [], zones: [], lookups: [proxiedHttpLookup], edges: [] });
    expect(reqsProxiedOnly.requiresCore).toBe(false);
    expect(reqsProxiedOnly.requiresEncrypted).toBe(false);

    mockApi([
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      {
        method: "GET",
        path: "/upstream-groups",
        pure: true,
        body: () => ({
          items: store.allGroups().map((g) => (g.id === "cloudflare" ? { ...g, system: true } : g)),
          next_cursor: null,
        }),
      },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", pure: true, body: { items: [proxiedHttpLookup], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/settings", pure: true, body: makeSettingsResponse({ dnssecGroup: "cloudflare" }) },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstreams/u-custom/health", pure: true, body: { upstream_id: "u-custom", sender: "core", paths: [] } },
      { method: "GET", path: "/upstream-groups/cloudflare/health", pure: true, body: { group_id: "cloudflare", sender: "core", strategy: "fastest", members: [] } },
      { method: "GET", path: "/upstream-groups/g-edit/health", pure: true, body: { group_id: "g-edit", sender: "core", strategy: "fastest", members: [] } },
      {
        method: "GET",
        path: "/references",
        body: async (c: Call) => {
          const id = c.query.get("id");
          if (id === "cloudflare") return { used_by: [], uses: [] };
          if (id === "g-edit") {
            if (refsMode === "pending") return await pendingRefs;
            if (refsMode === "error") return reply(500, { error: { code: "internal", message: "refs failed" } });
            if (refsMode === "used") {
              return {
                used_by: [
                  { kind: "lookup_provider", id: "lp-direct", name: "Direct Intel", field: "dns_group", role: "upstream_group", exists: true },
                ],
                uses: [],
              };
            }
          }
          return { used_by: [], uses: [] };
        },
      },
      {
        method: "PUT",
        path: "/upstreams/u-custom",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          upstreamPuts.push(body);
          store.upstreams = store.upstreams.map((u) => (u.id === "u-custom" ? body : u));
          return { id: "u-custom", entity: store.upstream("u-custom") ?? body, warnings: [] };
        },
      },
      {
        method: "PUT",
        path: "/upstream-groups/g-edit",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          groupPuts.push(body);
          store.groups = store.groups.map((g) => (g.id === "g-edit" ? body : g));
          return { id: "g-edit", entity: store.group("g-edit") ?? body, warnings: [] };
        },
      },
      {
        method: "DELETE",
        path: "/upstream-groups/g-edit",
        body: () => {
          deletedGroups.push("g-edit");
          store.groups = store.groups.filter((g) => g.id !== "g-edit");
          return reply(204, undefined);
        },
      },
    ]);

    // 1. System group cannot be deleted even when unassigned (used_by: []).
    const { qc } = renderLive("/upstream-groups/cloudflare");
    expect(await screen.findByText(/Not referenced by any profile/i)).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    expect(screen.getByRole("button", { name: /Delete upstream group/i })).toHaveAttribute("aria-disabled", "true");

    // 2. Upstream concurrent edit detection -> Conflict banner preserves draft -> Save mine over it succeeds.
    act(() => navigateLive("/upstreams/u-custom/settings"));
    await waitFor(() => expect(window.location.pathname).toBe("/upstreams/u-custom/settings"));
    const upName = await screen.findByLabelText("Name");
    await waitFor(() => expect(upName).toHaveValue("Custom DoT"));
    fireEvent.change(upName, { target: { value: "My Local Rename" } });
    // Mutate stored upstream behind the form's back.
    store.upstreams = store.upstreams.map((u) => (u.id === "u-custom" ? { ...u, name: "Edited Elsewhere", port: 8853 } : u));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Upstream changed elsewhere")).toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("My Local Rename");
    expect(upstreamPuts).toHaveLength(0);
    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(upstreamPuts).toHaveLength(1));
    expect(upstreamPuts[0]).toMatchObject({ name: "My Local Rename", port: 8853 });

    // 3. Group concurrent edit detection -> Conflict banner Reload resets to fresh state.
    act(() => navigateLive("/upstream-groups/g-edit/settings"));
    await waitFor(() => expect(window.location.pathname).toBe("/upstream-groups/g-edit/settings"));
    const grpName = await screen.findByLabelText("Name");
    await waitFor(() => expect(grpName).toHaveValue("Editable Group"));
    fireEvent.change(grpName, { target: { value: "My Group Draft" } });
    store.groups = store.groups.map((g) => (g.id === "g-edit" ? { ...g, name: "Server Group Rename" } : g));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Upstream group changed elsewhere")).toBeInTheDocument();
    expect(groupPuts).toHaveLength(0);
    fireEvent.click(screen.getByRole("button", { name: "Reload" }));
    await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("Server Group Rename"));

    // Saving over a later edit keeps what it set: here an explicit "no proxy", which is not the same as inheriting one.
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "My Group Draft" } });
    store.groups = store.groups.map((g) => (g.id === "g-edit" ? { ...g, strategy: "failover", proxy: null } : g));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    fireEvent.click(await screen.findByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(groupPuts).toHaveLength(1));
    expect(groupPuts[0]).toMatchObject({ name: "My Group Draft", strategy: "failover", proxy: null });
    await waitFor(() => expect(screen.queryByText("Upstream group changed elsewhere")).not.toBeInTheDocument());

    // 4. Core /references lifecycle on Overview: pending -> error -> retry (direct lookup dep link) -> confirmed unused -> delete.
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    expect(await screen.findByText("Checking references…")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    expect(screen.getByRole("button", { name: /Delete upstream group/i })).toHaveAttribute("aria-disabled", "true");

    refsMode = "error";
    resolveRefs(reply(500, { error: { code: "internal", message: "refs failed" } }));
    expect(await screen.findByRole("button", { name: "Retry" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Delete upstream group/i })).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    expect(await screen.findByText("Could not check references")).toBeInTheDocument();

    refsMode = "used";
    fireEvent.click(screen.getAllByRole("button", { name: "Retry" })[0]!);
    const directLookupLink = await screen.findByRole("link", { name: /Direct Intel/i });
    expect(directLookupLink).toHaveAttribute("href", "/lookup-providers/lp-direct");
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(screen.getByRole("button", { name: /Delete upstream group/i })).toHaveAttribute("aria-disabled", "true");

    refsMode = "unused";
    await act(async () => {
      await qc.invalidateQueries({ queryKey: qk.references("upstream_group", "g-edit") });
    });
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /Delete upstream group/i })).not.toHaveAttribute("aria-disabled", "true"),
    );
    fireEvent.click(screen.getByRole("button", { name: /Delete upstream group/i }));
    fireEvent.click(await screen.findByRole("button", { name: "Confirm delete" }));
    await waitFor(() => expect(deletedGroups).toEqual(["g-edit"]));
  });

  it("shows live routing warnings separately from invalid routes, blocks empty/missing/plain-proxied saves, preserves Core warnings, and restores keyboard focus on membership edits", async () => {
    const edges: EdgeView[] = [
      {
        id: "e-home",
        name: "Home gateway",
        status: { edge: "e-home", online: true, last_seen: "2026-12-20T00:00:00Z", alert_after_s: 300, dns_endpoints: [], conditions: [] },
      },
    ];
    const upstreams: UpstreamDef[] = [
      { id: "u-dot-1", name: "Alpha DoT", protocol: "dot", ip: "1.1.1.1", port: 853, tls_host: "one.one.one.one", operator: "cloudflare" },
      { id: "u-dot-2", name: "Beta DoT", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9" },
      { id: "u-dot-3", name: "Gamma DoT", protocol: "dot", ip: "8.8.8.8", port: 853, tls_host: "dns.google", operator: "google" },
      { id: "u-udp", name: "LAN UDP", protocol: "udp", ip: "192.168.1.53", port: 53, operator: "lan" },
    ];
    const proxies: ProxyDef[] = [
      { id: "px-http", name: "HTTP Egress", protocol: "http", address: "192.0.2.10:3128", reachable_from: { core: true, edges: "all" } },
      { id: "px-mtls", name: "Relay Tunnel", protocol: "mtls_tunnel", address: "192.0.2.11:443", reachable_from: { core: true, edges: "all" } },
    ];
    const store = new NetStore(upstreams, [
      { id: "g-route", name: "Routed Group", upstreams: ["u-dot-1", "u-dot-2", "u-dot-3"], strategy: "failover" },
    ]);
    const savedGroups: Record<string, unknown>[] = [];

    mockApi([
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      { method: "GET", path: "/upstreams/q9-omit/resolved", pure: true, body: () => store.upstreamView("q9-omit") },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: store.allGroups(), next_cursor: null }) },
      { method: "GET", path: "/upstream-groups/g-q9/resolved", pure: true, body: () => store.groupView("g-q9") },
      { method: "GET", path: "/proxies", pure: true, body: { items: proxies, next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: edges, next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: { items: [{ id: "home", name: "Home", upstream_group: "g-route" }], next_cursor: null } },
      { method: "GET", path: "/forward-zones", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/settings", pure: true, body: makeSettingsResponse() },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      { method: "GET", path: "/upstream-groups/g-route/health", pure: true, body: { group_id: "g-route", sender: "core", strategy: "failover", members: [] } },
      {
        method: "PUT",
        path: "/upstream-groups/g-route",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          savedGroups.push(body);
          store.groups = store.groups.map((g) => (g.id === "g-route" ? body : g));
          return {
            id: "g-route",
            entity: store.group("g-route") ?? body,
            warnings: [
              {
                severity: "warning",
                entity: "upstream_group",
                id: "g-route",
                code: body.proxy === "px-mtls" ? "proxy_fixed_origin" : "proxy_dot_port",
                message:
                  body.proxy === "px-mtls"
                    ? "Core warning: relay chooses fixed destination."
                    : "Core warning: HTTP proxy may refuse port 853.",
              },
            ],
          };
        },
      },
    ]);

    renderLive("/upstream-groups/g-route/settings");
    await screen.findByRole("combobox", { name: "Outbound proxy" });

    // 1. Optimistic mode help copy describes serving expired positive cached answers while refreshing in background.
    const optHelp = screen.getByRole("button", { name: "Help for Optimistic mode" });
    fireEvent.click(optHelp);
    expect(await screen.findByText(/expired positive cached answer immediately while refreshing it in the background/i)).toBeInTheDocument();
    expect(screen.queryByText(/Prefer the fastest healthy upstream/i)).not.toBeInTheDocument();
    fireEvent.click(optHelp);

    // 2. Keyboard focus restoration on Move up -> index 0, Move down -> last index, Remove middle/last/sole, Add last upstream.
    fireEvent.click(screen.getByRole("button", { name: "Move Beta DoT up" }));
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Move Beta DoT down" }));

    fireEvent.click(screen.getByRole("button", { name: "Move Alpha DoT down" }));
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Move Alpha DoT up" }));

    fireEvent.click(screen.getByRole("button", { name: "Remove Beta DoT" }));
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Remove Gamma DoT" }));

    fireEvent.click(screen.getByRole("button", { name: "Remove Alpha DoT" }));
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Remove Gamma DoT" }));

    // Removing the last member focuses Add upstream AND blocks saving an empty group!
    fireEvent.click(screen.getByRole("button", { name: "Remove Gamma DoT" }));
    expect(document.activeElement).toBe(screen.getByRole("combobox", { name: "Add upstream" }));
    expect(screen.getByText("Add at least one upstream to this group.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(
      await screen.findByText("Add at least one upstream to this group.", { selector: ".field-error" }),
    ).toBeInTheDocument();
    expect(savedGroups).toHaveLength(0);

    // Adding all remaining standalone upstreams unmounts Add upstream and focuses the newly added item's Remove button.
    await chooseOption("Add upstream", /Alpha DoT/);
    await chooseOption("Add upstream", /Beta DoT/);
    await chooseOption("Add upstream", /Gamma DoT/);
    await chooseOption("Add upstream", /LAN UDP/);
    expect(screen.queryByRole("combobox", { name: "Add upstream" })).not.toBeInTheDocument();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Remove LAN UDP" }));
    fireEvent.click(screen.getByRole("button", { name: "Remove LAN UDP" }));

    // 3. DoT through HTTP proxy shows advisory warning (not invalid route) and Save succeeds surfacing Core's warning.
    await chooseOption("Outbound proxy", "HTTP Egress");
    expect(await screen.findByText(/Many HTTP proxies allow CONNECT only to port 443/i)).toBeInTheDocument();
    expect(screen.queryByText("Invalid route")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(savedGroups).toHaveLength(1));
    expect(await screen.findByText(/^Upstream group ".*" saved with a warning$/)).toBeInTheDocument();
    expect(screen.getAllByText(/Core warning: HTTP proxy may refuse port 853\./i).length).toBeGreaterThan(0);

    // 4. mTLS tunnel shows fixed destination advisory warning and Save succeeds surfacing Core's warning.
    await chooseOption("Outbound proxy", "Relay Tunnel");
    expect(await screen.findByText(/relay chooses the final destination/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(savedGroups).toHaveLength(2));
    expect(screen.getAllByText(/Core warning: relay chooses fixed destination\./i).length).toBeGreaterThan(0);

    // 5. Replacing encrypted members with plain UDP while proxied shows Invalid route and blocks Save.
    fireEvent.click(screen.getByRole("button", { name: "Remove Alpha DoT" }));
    fireEvent.click(screen.getByRole("button", { name: "Remove Beta DoT" }));
    fireEvent.click(screen.getByRole("button", { name: "Remove Gamma DoT" }));
    await chooseOption("Add upstream", /LAN UDP/);
    expect(await screen.findByText(/plain DNS cannot be routed through a proxy/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(savedGroups).toHaveLength(2);
  });

  it("shows preset problems, field validation beside Name and Preset, clears obsolete errors, and offers Retry on failed inspector, resolved, health, preview, and dependency loads", async () => {
    let failUpstreams = true;
    let failResolved = true;
    let failHealth = true;
    let failPreview = true;
    let failGroupDeps = true;

    const store = new NetStore(
      [
        { id: "u-next", name: "NextDNS DoT", preset: { id: "nextdns", params: { profile: "abc123", transport: "dot", address: "v4a" } } },
      ],
      [],
    );

    mockApi([
      {
        method: "GET",
        path: "/upstreams",
        pure: true,
        body: () => (failUpstreams ? reply(500, { error: { code: "internal", message: "upstreams failed" } }) : { items: store.allUpstreams(), next_cursor: null }),
      },
      {
        method: "GET",
        path: "/upstreams/u-next/resolved",
        pure: true,
        body: () => (failResolved ? reply(500, { error: { code: "internal", message: "resolved failed" } }) : store.upstreamView("u-next")),
      },
      {
        method: "GET",
        path: "/upstreams/u-next/health",
        body: () =>
          failHealth
            ? reply(500, { error: { code: "internal", message: "health failed" } })
            : { upstream_id: "u-next", sender: "core", paths: [] },
      },
      {
        method: "POST",
        path: "/upstream-drafts/resolve",
        body: (c: Call) => {
          if (failPreview) return reply(500, { error: { code: "internal", message: "preview failed" } });
          const body = c.body as Record<string, unknown>;
          return {
            stored: body,
            inherited: {},
            effective: body,
            provenance: {},
            chain: [],
            preset_problem: 'preset "nextdns": profile: the NextDNS configuration ID, letters and digits',
          };
        },
      },
      {
        method: "GET",
        path: "/proxies",
        pure: true,
        body: () => (failGroupDeps ? reply(500, { error: { code: "internal", message: "proxies failed" } }) : { items: [], next_cursor: null }),
      },
      { method: "GET", path: "/upstream-groups", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
    ]);

    // 1. Failed inspector load -> Retry recovers.
    renderLive("/upstreams/u-next");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(inspector).findByText("Could not load upstream")).toBeInTheDocument();
    failUpstreams = false;
    fireEvent.click(within(inspector).getByRole("button", { name: "Retry" }));
    expect(await within(inspector).findByText("Could not load endpoint health")).toBeInTheDocument();

    // 2. Failed health read -> Retry recovers.
    failHealth = false;
    const healthSection = screen.getByText("Could not load endpoint health").closest(".note") as HTMLElement;
    fireEvent.click(within(healthSection).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.queryByText("Could not load endpoint health")).not.toBeInTheDocument());

    // 3. Failed resolved config load -> Retry recovers.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByText("Could not load upstream settings")).toBeInTheDocument();
    failResolved = false;
    const resolvedNote = screen.getByText("Could not load upstream settings").closest(".note") as HTMLElement;
    fireEvent.click(within(resolvedNote).getByRole("button", { name: "Retry" }));
    const nameInput = await screen.findByLabelText("Name");

    // 4. Blank Name renders inline .field-error and clears on edit.
    fireEvent.change(nameInput, { target: { value: "   " } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Enter a name for the upstream.", { selector: ".field-error" })).toBeInTheDocument();
    fireEvent.change(nameInput, { target: { value: "NextDNS Valid" } });
    expect(screen.queryByText("Enter a name for the upstream.")).not.toBeInTheDocument();

    // 5. Preview error shows Retry; retrying surfaces preset_problem beside PresetParamControls.
    fireEvent.change(screen.getByLabelText("NextDNS configuration ID"), { target: { value: "bad id!" } });
    expect(await screen.findByText("Could not preview preset")).toBeInTheDocument();
    failPreview = false;
    const previewNote = screen.getByText("Could not preview preset").closest(".note") as HTMLElement;
    fireEvent.click(within(previewNote).getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Preset problem")).toBeInTheDocument();
    expect(screen.getByText(/the NextDNS configuration ID, letters and digits/)).toBeInTheDocument();

    // 6. UpstreamGroupCreateForm failed dependency load shows Retry and recovers.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    act(() => navigateLive("/upstream-groups"));
    fireEvent.click(await screen.findByRole("link", { name: /New upstream group/i }));
    const groupDialog = await screen.findByRole("dialog", { name: "New upstream group" });
    expect(await within(groupDialog).findByText("Could not load group requirements")).toBeInTheDocument();
    failGroupDeps = false;
    const depNote = within(groupDialog).getByText("Could not load group requirements").closest(".note") as HTMLElement;
    fireEvent.click(within(depNote).getByRole("button", { name: "Retry" }));
    await waitFor(() =>
      expect(within(groupDialog).queryByText("Could not load group requirements")).not.toBeInTheDocument(),
    );

    // Blank Name in UpstreamGroupCreateForm renders inline beside Name and clears on edit.
    fireEvent.click(within(groupDialog).getByRole("button", { name: "Create upstream group" }));
    expect(
      await within(groupDialog).findByText("Enter a name for the upstream group.", { selector: ".field-error" }),
    ).toBeInTheDocument();
    fireEvent.change(within(groupDialog).getByLabelText("Name"), { target: { value: "Recovered Group" } });
    expect(within(groupDialog).queryByText("Enter a name for the upstream group.")).not.toBeInTheDocument();

    // Same-preset parameter change in UpstreamGroupCreateForm preserves excluded slots.
    await chooseOption("Preset", "Quad9", groupDialog);
    const v6aToggle = await within(groupDialog).findByRole("switch", { name: /V6A/i });
    fireEvent.click(v6aToggle);
    expect(v6aToggle).toHaveAttribute("aria-checked", "false");
    await chooseOption("Transport", "DNS over HTTPS (DoH)", groupDialog);
    await waitFor(() =>
      expect(within(groupDialog).getByRole("switch", { name: /V6A.*DoH/i })).toHaveAttribute("aria-checked", "false"),
    );
  });

  it("keeps saved missing or unavailable proxies visible with Retry, validates edge reachability, and retries failed group inspector, health, and resolved reads", async () => {
    let failGroups = true;
    let failGroupHealth = true;
    let failGroupResolved = true;
    let failProxies = true;
    let putCount = 0;

    const edges: EdgeView[] = [
      {
        id: "e-home",
        name: "Home gateway",
        status: { edge: "e-home", online: true, last_seen: "2026-12-20T00:00:00Z", alert_after_s: 300, dns_endpoints: [], conditions: [] },
      },
    ];
    const upstreams: UpstreamDef[] = [
      { id: "u-dot", name: "Quad9 DoT", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9" },
    ];
    const proxies: ProxyDef[] = [
      { id: "px-core-only", name: "Core Only", protocol: "https", address: "192.0.2.10:443", reachable_from: { core: true, edges: [] } },
      { id: "px-all", name: "All Gateways", protocol: "https", address: "192.0.2.11:443", reachable_from: { core: true, edges: "all" } },
    ];
    const store = new NetStore(upstreams, [
      { id: "g-prox", name: "Proxied Group", upstreams: ["u-dot"], proxy: "px-gone" },
    ]);

    mockApi([
      {
        method: "GET",
        path: "/upstream-groups",
        pure: true,
        body: () => (failGroups ? reply(500, { error: { code: "internal", message: "groups failed" } }) : { items: store.allGroups(), next_cursor: null }),
      },
      {
        method: "GET",
        path: "/upstream-groups/g-prox/health",
        body: () =>
          failGroupHealth
            ? reply(500, { error: { code: "internal", message: "group health failed" } })
            : { group_id: "g-prox", sender: "core", strategy: "fastest", members: [] },
      },
      {
        method: "GET",
        path: "/upstream-groups/g-prox/resolved",
        pure: true,
        body: () =>
          failGroupResolved
            ? reply(500, { error: { code: "internal", message: "group resolved failed" } })
            : store.groupView("g-prox"),
      },
      {
        method: "GET",
        path: "/proxies",
        pure: true,
        body: () => (failProxies ? reply(500, { error: { code: "internal", message: "proxies failed" } }) : { items: proxies, next_cursor: null }),
      },
      { method: "GET", path: "/upstreams", pure: true, body: { items: upstreams, next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: edges, next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: { items: [{ id: "home", name: "Home", upstream_group: "g-prox" }], next_cursor: null } },
      { method: "GET", path: "/forward-zones", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/settings", pure: true, body: makeSettingsResponse() },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      {
        method: "PUT",
        path: "/upstream-groups/g-prox",
        body: (c: Call) => {
          putCount += 1;
          const body = c.body as Record<string, unknown>;
          store.groups = store.groups.map((g) => (g.id === "g-prox" ? body : g));
          return { id: "g-prox", entity: store.group("g-prox") ?? body, warnings: [] };
        },
      },
    ]);

    renderLive("/upstream-groups/g-prox");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(inspector).findByText("Could not load upstream group")).toBeInTheDocument();
    failGroups = false;
    fireEvent.click(within(inspector).getByRole("button", { name: "Retry" }));

    expect(await within(inspector).findByText("Could not load group health")).toBeInTheDocument();
    failGroupHealth = false;
    const healthNote = within(inspector).getByText("Could not load group health").closest(".note") as HTMLElement;
    fireEvent.click(within(healthNote).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(within(inspector).queryByText("Could not load group health")).not.toBeInTheDocument());

    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    expect(await within(inspector).findByText("Could not load upstream group settings")).toBeInTheDocument();
    failGroupResolved = false;
    const resNote = within(inspector).getByText("Could not load upstream group settings").closest(".note") as HTMLElement;
    fireEvent.click(within(resNote).getByRole("button", { name: "Retry" }));

    // While /proxies fails, saved proxy px-gone stays visible with unavailable label and Retry button.
    const proxyCombo = await within(inspector).findByRole("combobox", { name: "Outbound proxy" });
    expect(proxyCombo).toHaveTextContent("px-gone (unavailable — choices failed to load)");
    expect(within(inspector).getByText("Could not load proxies")).toBeInTheDocument();

    // Retry loads /proxies: px-gone is now identified as missing, Core-only proxy is disabled for gateway consumer, and missing proxy blocks save.
    failProxies = false;
    const proxNote = within(inspector).getByText("Could not load proxies").closest(".note") as HTMLElement;
    fireEvent.click(within(proxNote).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(proxyCombo).toHaveTextContent("px-gone (missing)"));
    expect(await within(inspector).findByText(/Selected proxy “px-gone” does not exist\./)).toBeInTheDocument();

    fireEvent.change(within(inspector).getByLabelText("Name"), { target: { value: "Proxied Group Renamed" } });
    fireEvent.click(within(inspector).getByRole("button", { name: "Apply Changes" }));
    expect(
      await within(inspector).findByText(/Selected proxy “px-gone” does not exist\./, { selector: ".field-error" }),
    ).toBeInTheDocument();
    expect(putCount).toBe(0);

    await openChoice("Outbound proxy", inspector);
    expect(
      await screen.findByRole("option", { name: /Core Only.*Proxy unavailable to gateway \(Home gateway\)/ }),
    ).toHaveAttribute("aria-disabled", "true");
    await closeChoice("Outbound proxy", inspector);

    await chooseOption("Outbound proxy", "All Gateways", inspector);
    fireEvent.click(within(inspector).getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putCount).toBe(1));
  });
});

describe("resetting a group's stored overrides", () => {
  function openGroup() {
    const upstreams: UpstreamDef[] = [
      { id: "u-dot", name: "Quad9 DoT", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9" },
      { id: "u-plain", name: "Router", protocol: "udp", ip: "192.0.2.53", port: 53, operator: "router" },
    ];
    const proxies: ProxyDef[] = [
      { id: "p1", name: "Proxy one", protocol: "https", address: "192.0.2.11:443", reachable_from: { core: true, edges: "all" } },
    ];
    const store = new NetStore(upstreams, [
      { id: "g", name: "Group", upstreams: ["u-dot"], strategy: "failover", optimistic: false, proxy: "p1" },
    ]);
    const saved: Record<string, unknown>[] = [];
    const none = { items: [], next_cursor: null };
    mockApi([
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: store.allGroups(), next_cursor: null }) },
      { method: "GET", path: "/upstream-groups/g/resolved", pure: true, body: () => store.groupView("g") },
      { method: "GET", path: "/upstream-groups/g/health", pure: true, body: { group_id: "g", sender: "core", strategy: "failover", members: [] } },
      { method: "GET", path: "/proxies", pure: true, body: { items: proxies, next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: none },
      { method: "GET", path: "/forward-zones", pure: true, body: none },
      { method: "GET", path: "/lookup-providers", pure: true, body: none },
      { method: "GET", path: "/edges", pure: true, body: none },
      { method: "GET", path: "/settings", pure: true, body: makeSettingsResponse() },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      {
        method: "PUT",
        path: "/upstream-groups/g",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          saved.push(body);
          store.groups = [body];
          return { id: "g", entity: store.group("g") ?? body, warnings: [] };
        },
      },
    ]);
    renderLive("/upstream-groups/g/settings");
    return { saved, store };
  }

  it("shows the default strategy, optimistic mode and proxy that saving then applies", async () => {
    const { saved, store } = openGroup();
    expect(await screen.findByRole("combobox", { name: "Selection strategy" })).toHaveTextContent("Failover (in order)");
    fireEvent.click(screen.getByRole("button", { name: "Reset Selection strategy to default" }));
    fireEvent.click(screen.getByRole("button", { name: "Reset Optimistic mode to default" }));
    fireEvent.click(screen.getByRole("button", { name: "Reset Outbound proxy to default" }));
    const shown = () => ({
      strategy: screen.getByRole("combobox", { name: "Selection strategy" }).textContent,
      optimistic: screen.getByRole("switch", { name: "Optimistic mode" }).getAttribute("aria-checked"),
      proxy: screen.getByRole("combobox", { name: "Outbound proxy" }).textContent,
    });
    const beforeSave = shown();
    expect(beforeSave).toEqual({
      strategy: expect.stringContaining("Fastest") as string,
      optimistic: "true",
      proxy: expect.stringContaining("Direct") as string,
    });

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(saved).toHaveLength(1));
    expect(store.group("g")).toMatchObject({ strategy: "fastest", optimistic: true });
    for (const field of ["strategy", "optimistic", "proxy"]) expect(saved[0]).not.toHaveProperty(field);
    await waitFor(() => expect(screen.queryByRole("button", { name: "Apply Changes" })).not.toBeInTheDocument());
    expect(beforeSave).toEqual(shown());
  });

  it("marks only settings that differ from the saved group, until the change is cancelled", async () => {
    openGroup();
    const strategy = await screen.findByRole("combobox", { name: "Selection strategy" });
    const optimistic = screen.getByRole("switch", { name: "Optimistic mode" });
    const proxy = screen.getByRole("combobox", { name: "Outbound proxy" });
    const marked = () => [strategy, optimistic, proxy].map((control) => control.hasAttribute("data-edited"));
    expect(marked()).toEqual([false, false, false]);

    fireEvent.click(optimistic);
    fireEvent.click(screen.getByRole("button", { name: "Reset Outbound proxy to default" }));
    expect(marked()).toEqual([false, true, true]);
    fireEvent.click(optimistic);
    expect(marked()).toEqual([false, false, true]);

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(marked()).toEqual([false, false, false]);
  });

  it("saves plain members once the stored proxy is reset", async () => {
    const { saved } = openGroup();
    fireEvent.click(await screen.findByRole("button", { name: "Reset Outbound proxy to default" }));
    fireEvent.click(screen.getByRole("button", { name: "Remove Quad9 DoT" }));
    await chooseOption("Add upstream", /Router/);
    expect(screen.queryByText(/Proxied groups require DoT or DoH/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(saved).toHaveLength(1));
    expect(saved[0]).not.toHaveProperty("proxy");
  });

  it("shows the default again for a new group whose preset was previewed with an own strategy", async () => {
    const store = new NetStore([], []);
    const created: Record<string, unknown>[] = [];
    const none = { items: [], next_cursor: null };
    mockApi([
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: store.allGroups(), next_cursor: null }) },
      { method: "GET", path: "/settings", pure: true, body: makeSettingsResponse() },
      ...["/proxies", "/profiles", "/forward-zones", "/lookup-providers", "/edges"].map((path) => ({ method: "GET", path, pure: true, body: none })),
      {
        method: "POST",
        path: "/upstream-groups",
        status: 201,
        body: (c: Call) => {
          const group = c.body as Record<string, unknown>;
          created.push(group);
          store.groups.push(group);
          return { entity: store.group(String(group.id)) ?? group, effects: { none: true } };
        },
      },
    ]);
    renderLive("/upstream-groups");
    fireEvent.click(await screen.findByRole("link", { name: /New upstream group/i }));
    const dialog = await screen.findByRole("dialog", { name: "New upstream group" });
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Home" } });
    await chooseOption("Preset", "Quad9", dialog);
    await chooseOption("Selection strategy", "Failover (in order)", dialog);
    expect(within(dialog).getByRole("combobox", { name: "Selection strategy" })).not.toHaveAttribute("data-edited");
    // The preview for the new transport is made with the strategy chosen above.
    await chooseOption("Transport", "DNS over HTTPS (DoH)", dialog);
    await waitFor(() => expect(within(dialog).getAllByRole("switch", { name: /DoH/i }).length).toBeGreaterThan(0));
    fireEvent.click(within(dialog).getByRole("button", { name: "Reset Selection strategy to default" }));
    expect(within(dialog).getByRole("combobox", { name: "Selection strategy" })).toHaveTextContent("Fastest");
    expect(within(dialog).getAllByRole("switch", { name: /DoH/i }).length).toBeGreaterThan(0);
    fireEvent.click(within(dialog).getByRole("button", { name: /^Create/ }));
    await waitFor(() => expect(created).toHaveLength(1));
    expect(created[0]).toMatchObject({ preset: { id: "quad9", params: { transport: "doh" } } });
    expect(created[0]).not.toHaveProperty("strategy");
  });
});
