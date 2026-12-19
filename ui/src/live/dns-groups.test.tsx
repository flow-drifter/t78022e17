import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { qk } from "@/api/queries/keys";
import type { ForwardZoneDef, ProfileDef, ProxyDef, UpstreamDef, UpstreamGroupDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, type Call } from "@/test/mock-api";
import { NetStore } from "@/test/net-model";
import { LiveApp } from "./app";
import {
  classifyLiveDnsGroups,
  encryptedGroupUnavailableReason,
  isProxyReachableFromCore,
  lookupGroupUnavailableReason,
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
    {
      method: "GET",
      path: "/dnssec/queue",
      pure: true,
      body: () => ({
        items: [],
        depth: 0,
        crosscheck_depth: 0,
        crosscheck_items: [],
        crosscheck_paused: isConflicting(),
        crosscheck_conflicts: [],
      }),
    },
    { method: "GET", path: "/dnssec/results", pure: true, body: { items: [], next_cursor: null, range: null } },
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
    expect(isProxyReachableFromCore(null, proxies)).toBe(true);
    expect(isProxyReachableFromCore("px-core", proxies)).toBe(true);
    expect(isProxyReachableFromCore("px-edge", proxies)).toBe(false);
    expect(isProxyReachableFromCore("px-missing", proxies)).toBe(false);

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

  it("keeps a deliberate replacement across a toggle round trip and clears stored group when saved off", async () => {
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

    // Turning cross-checks off and saving clears stored group as well.
    fireEvent.click(screen.getByRole("switch", { name: "Cross-check unsigned answers" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(scenario.state().crosscheckEnabled).toBe(false));
    expect(scenario.state().crosscheckGroup).toBeNull();
    expect(scenario.putSettingsBodies.at(-1)).toEqual({ crosscheck: { enabled: null, group: null } });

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
    expect(screen.getByRole("link", { name: /Open alert/i })).toHaveAttribute("href", "/alerts/42");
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
        body: () => ({
          version: "v1",
          stored: ["dnssec.group"],
          read_only: [],
          release_keys: [],
          crosscheck_paused: false,
          crosscheck_conflicts: [],
          settings: {
            retention: { short_term: "3d", long_term: "60d", raw_downloads_previous: 2 },
            feeds: { max_download_mib: 256, max_per_provider: 50 },
            dnssec: { audit: { enabled: true }, group: "deleted-group", dedupe_window: "1d", max_per_minute: 120 },
            crosscheck: { enabled: false, group: null, dedupe_window: "1d", max_per_minute: 60, negative: true, sinkhole: true },
            resolver: "system",
            metrics: { enabled: false, port: 9464, bind: null },
          },
          lanca: { zones: ["home.arpa"], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
        }),
      },
      { method: "PUT", path: "/settings", body: () => ({}) },
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: store.allGroups(), next_cursor: null }) },
      { method: "GET", path: "/proxies", pure: true, body: () => ({ items: proxies, next_cursor: null }) },
      {
        method: "GET",
        path: "/profiles",
        pure: true,
        body: { items: [{ id: "default", name: "Default", upstream_group: "cloudflare" }], next_cursor: null },
      },
      { method: "GET", path: "/forward-zones", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/dnssec/queue", pure: true, body: { items: [], depth: 0, crosscheck_depth: 0, crosscheck_items: [], crosscheck_paused: false, crosscheck_conflicts: [] } },
      { method: "GET", path: "/dnssec/results", pure: true, body: { items: [], next_cursor: null, range: null } },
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
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => ({
          version: "v1",
          stored: [],
          read_only: [],
          release_keys: [],
          crosscheck_paused: false,
          crosscheck_conflicts: [],
          settings: {
            retention: { short_term: "3d", long_term: "60d", raw_downloads_previous: 2 },
            feeds: { max_download_mib: 256, max_per_provider: 50 },
            dnssec: { audit: { enabled: true }, group: "cloudflare", dedupe_window: "1d", max_per_minute: 120 },
            crosscheck: { enabled: false, group: null, dedupe_window: "1d", max_per_minute: 60, negative: true, sinkhole: true },
            resolver: "system",
            metrics: { enabled: false, port: 9464, bind: null },
          },
          lanca: { zones: ["home.arpa"], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
        }),
      },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          savedSettingsPatch = c.body as Record<string, unknown>;
          return {
            version: "v2",
            stored: ["retention.short_term", "crosscheck.enabled", "crosscheck.group"],
            read_only: [],
            release_keys: [],
            crosscheck_paused: false,
            crosscheck_conflicts: [],
            settings: {
              retention: { short_term: "5d", long_term: "60d", raw_downloads_previous: 2 },
              feeds: { max_download_mib: 256, max_per_provider: 50 },
              dnssec: { audit: { enabled: true }, group: "cloudflare", dedupe_window: "1d", max_per_minute: 120 },
              crosscheck: { enabled: true, group: "independent-quad9", dedupe_window: "1d", max_per_minute: 60, negative: true, sinkhole: true },
              resolver: "system",
              metrics: { enabled: false, port: 9464, bind: null },
            },
            lanca: { zones: ["home.arpa"], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
          };
        },
      },
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: store.allGroups(), next_cursor: null }) },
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
      { method: "GET", path: "/forward-zones", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/dnssec/queue", pure: true, body: { items: [], depth: 0, crosscheck_depth: 0, crosscheck_items: [], crosscheck_paused: false, crosscheck_conflicts: [] } },
      { method: "GET", path: "/dnssec/results", pure: true, body: { items: [], next_cursor: null, range: null } },
    ]);

    const { qc } = renderLive("/settings");
    await screen.findByRole("combobox", { name: "DNSSEC upstream group" });
    fireEvent.change(screen.getByLabelText("Short-term storage"), { target: { value: "5d" } });

    // 1. DNSSEC inline creation rejects UDP-only group without POST /upstream-groups.
    await chooseOption("DNSSEC upstream group", "+ Create upstream group");
    const dialog = await screen.findByRole("dialog", { name: "Create upstream group" });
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
    const proxyDialog = await screen.findByRole("dialog", { name: "Create proxy" });
    expect(within(proxyDialog).queryByRole("switch", { name: "Reachable from Core" })).not.toBeInTheDocument();
    fireEvent.change(within(proxyDialog).getByLabelText("Name"), { target: { value: "Core egress" } });
    fireEvent.change(within(proxyDialog).getByLabelText("IP address and port"), { target: { value: "192.0.2.20:3128" } });
    fireEvent.click(within(proxyDialog).getByRole("button", { name: "Create proxy" }));
    await waitFor(() => expect(createdProxies).toHaveLength(1));
    expect(createdProxies[0]).toMatchObject({
      id: "core-egress",
      reachable_from: { core: true, edges: [] },
    });
    await waitFor(() => expect(within(dialog).getByRole("combobox", { name: "Outbound proxy" })).toHaveTextContent("Core egress"));

    // 3. If the chosen proxy becomes unreachable from Core before submit, inline creation refuses submit.
    const egressIdx = proxies.findIndex((p) => p.id === "core-egress");
    const egressProxy = proxies[egressIdx];
    if (!egressProxy) throw new Error("expected created core-egress proxy");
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
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create upstream group" })).not.toBeInTheDocument());
    expect(screen.getByRole("combobox", { name: "DNSSEC upstream group" })).toHaveTextContent("Cloudflare");
    expect(screen.getByLabelText<HTMLInputElement>("Short-term storage").value).toBe("5d");

    // 4. Cross-check inline creation rejects conflicting Cloudflare preset and accepts independent Quad9 preset.
    fireEvent.click(screen.getByRole("switch", { name: "Cross-check unsigned answers" }));
    await chooseOption("Independent upstream group", "+ Create upstream group");
    const ccDialog = await screen.findByRole("dialog", { name: "Create upstream group" });
    fireEvent.change(within(ccDialog).getByLabelText("Name"), { target: { value: "Conflicting CF" } });
    await chooseOption("Preset", "Cloudflare", ccDialog);
    fireEvent.click(within(ccDialog).getByRole("button", { name: "Create upstream group" }));
    expect(await within(ccDialog).findByText(/Shares a provider with device DNS/i)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstream-groups")).toHaveLength(0);

    fireEvent.change(within(ccDialog).getByLabelText("Name"), { target: { value: "Independent Quad9" } });
    await chooseOption("Preset", "Quad9", ccDialog);
    fireEvent.click(within(ccDialog).getByRole("button", { name: "Create upstream group" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create upstream group" })).not.toBeInTheDocument());
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstream-groups")).toHaveLength(1);
    expect(screen.getByRole("combobox", { name: "Independent upstream group" })).toHaveTextContent("Independent Quad9");
    expect(screen.getByLabelText<HTMLInputElement>("Short-term storage").value).toBe("5d");

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(savedSettingsPatch).toBeDefined());
    expect(savedSettingsPatch).toEqual({
      retention: { short_term: "5d" },
      crosscheck: { enabled: true, group: "independent-quad9" },
    });
  });

  it("keeps inline group creation submit disabled until required eligibility queries load", async () => {
    let resolveProfiles!: (val: unknown) => void;
    const profilesDeferred = new Promise((resolve) => {
      resolveProfiles = resolve;
    });
    const store = new NetStore([], [{ id: "cloudflare", name: "Cloudflare", preset: { id: "cloudflare", params: {} } }]);

    const api = mockApi([
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: {
          version: "v1",
          stored: [],
          read_only: [],
          release_keys: [],
          crosscheck_paused: false,
          crosscheck_conflicts: [],
          settings: {
            retention: { short_term: "3d", long_term: "60d", raw_downloads_previous: 2 },
            feeds: { max_download_mib: 256, max_per_provider: 50 },
            dnssec: { audit: { enabled: true }, group: "cloudflare", dedupe_window: "1d", max_per_minute: 120 },
            crosscheck: { enabled: false, group: null, dedupe_window: "1d", max_per_minute: 60, negative: true, sinkhole: true },
            resolver: "system",
            metrics: { enabled: false, port: 9464, bind: null },
          },
          lanca: { zones: ["home.arpa"], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
        },
      },
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: store.allGroups(), next_cursor: null }) },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: () => profilesDeferred },
      { method: "GET", path: "/forward-zones", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/dnssec/queue", pure: true, body: { items: [], depth: 0, crosscheck_depth: 0, crosscheck_items: [], crosscheck_paused: false, crosscheck_conflicts: [] } },
      { method: "GET", path: "/dnssec/results", pure: true, body: { items: [], next_cursor: null, range: null } },
    ]);

    renderLive("/settings");
    fireEvent.click(await screen.findByRole("switch", { name: "Cross-check unsigned answers" }));
    await chooseOption("Independent upstream group", "+ Create upstream group");
    const dialog = await screen.findByRole("dialog", { name: "Create upstream group" });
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

    renderLive("/lookups");
    fireEvent.click(await screen.findByRole("button", { name: /New lookup provider/i }));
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
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: {
          version: "v1",
          stored: [],
          read_only: [],
          release_keys: [],
          crosscheck_paused: false,
          crosscheck_conflicts: [],
          settings: {
            retention: { short_term: "3d", long_term: "60d", raw_downloads_previous: 2 },
            feeds: { max_download_mib: 256, max_per_provider: 50 },
            dnssec: { audit: { enabled: true }, group: "cloudflare", dedupe_window: "1d", max_per_minute: 120 },
            crosscheck: { enabled: false, group: null, dedupe_window: "1d", max_per_minute: 60, negative: true, sinkhole: true },
            resolver: "system",
            metrics: { enabled: false, port: 9464, bind: null },
          },
          lanca: { zones: ["home.arpa"], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
        },
      },
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: store.allGroups(), next_cursor: null }) },
      { method: "GET", path: "/proxies", pure: true, body: { items: proxies, next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstream-groups/cloudflare/health", pure: true, body: { group_id: "cloudflare", sender: "core", strategy: "fastest", members: [] } },
    ]);

    renderLive("/groups/cloudflare");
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
    const store = new NetStore(
      [
        {
          id: "q9-preset",
          name: "Quad9 Preset",
          preset: { id: "quad9", params: { transport: "dot", address: "v4a" } },
        },
      ],
      [],
    );
    const createdBodies: Record<string, unknown>[] = [];
    const updatedBodies: Record<string, unknown>[] = [];

    mockApi([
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
    fireEvent.click(screen.getByRole("button", { name: /New upstream/i }));
    const dialog = await screen.findByRole("dialog", { name: "New upstream" });
    await chooseOption("Preset", "Quad9", dialog);
    expect(within(dialog).queryByLabelText("DNS provider")).not.toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Quad9 Secondary" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream" }));
    await waitFor(() => expect(createdBodies).toHaveLength(1));
    expect(createdBodies[0]).not.toHaveProperty("operator");
    expect(createdBodies[0]).toMatchObject({ preset: { id: "quad9" } });
  });

  it("requires valid custom DNS provider in UpstreamSettingsForm without duplicating the validation error", async () => {
    const store = new NetStore(
      [
        {
          id: "q9-preset",
          name: "Quad9 Preset",
          preset: { id: "quad9", params: { transport: "dot", address: "v4a" } },
        },
      ],
      [],
    );
    const updatedBodies: Record<string, unknown>[] = [];

    mockApi([
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: store.allUpstreams(), next_cursor: null }) },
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

    renderLive("/upstreams/q9-preset");
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    await screen.findByLabelText("Name");

    // Switching Preset -> Custom reveals an empty DNS provider input (no preset operator leaked).
    await chooseOption("Preset", "Custom (no preset)");
    const providerInput = await screen.findByLabelText("DNS provider");
    expect(providerInput).toHaveValue("");

    // Blank provider is rejected once (not duplicated as saveError) and sends no PUT.
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findAllByText("Enter a value for DNS provider.")).toHaveLength(1);
    expect(updatedBodies).toHaveLength(0);

    // Invalid characters are rejected once and send no PUT.
    fireEvent.change(providerInput, { target: { value: "bad provider" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findAllByText(/Use 1 to 64 letters, digits, dots, underscores or hyphens/i)).toHaveLength(1);
    expect(updatedBodies).toHaveLength(0);

    // Valid mixed-case provider normalizes to lowercase and saves cleanly.
    fireEvent.change(providerInput, { target: { value: "Office-DNS" } });
    expect(providerInput).toHaveValue("office-dns");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(updatedBodies).toHaveLength(1));
    expect(updatedBodies[0]).toMatchObject({ id: "q9-preset", preset: null, operator: "office-dns" });
  });

  it("explains why DNS provider identity matters and reuses custom and preset names case-insensitively", async () => {
    const store = new NetStore([], []);
    const createdBodies: Record<string, unknown>[] = [];

    mockApi([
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
      { method: "GET", path: "/upstream-groups", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
    ]);

    renderLive("/upstreams");
    fireEvent.click(await screen.findByRole("button", { name: /New upstream/i }));
    const dialog = await screen.findByRole("dialog", { name: "New upstream" });

    // Hint and help popover explain why identity matters.
    expect(within(dialog).getByText("Use the same name for servers run by the same provider.")).toBeInTheDocument();
    const helpBtn = within(dialog).getByRole("button", { name: "Help for DNS provider" });
    fireEvent.click(helpBtn);
    expect(await screen.findByText(/avoid asking a DNS provider to double-check its own answers/i)).toBeInTheDocument();
    fireEvent.click(helpBtn);

    // Preset -> Custom keeps provider input blank.
    await chooseOption("Preset", "Quad9", dialog);
    await chooseOption("Preset", "Custom (no preset)", dialog);
    const providerInput = within(dialog).getByLabelText("DNS provider");
    expect(providerInput).toHaveValue("");

    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Office resolver" } });
    await chooseOption("Protocol", "Plain DNS (UDP)", dialog);
    fireEvent.change(within(dialog).getByLabelText("IP address"), { target: { value: "192.168.1.53" } });

    // Blank and invalid provider names are rejected without POST /upstreams.
    fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream" }));
    expect(await within(dialog).findAllByText("Enter a value for DNS provider.")).toHaveLength(1);
    expect(createdBodies).toHaveLength(0);

    fireEvent.change(providerInput, { target: { value: "office dns" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream" }));
    expect(await within(dialog).findAllByText(/Use 1 to 64 letters, digits, dots, underscores or hyphens/i)).toHaveLength(1);
    expect(createdBodies).toHaveLength(0);

    // Mixed-case existing preset provider matches case-insensitively without offering a duplicate new name.
    const showProvidersBtn = within(dialog).getByRole("button", { name: "Show DNS providers" });
    fireEvent.click(showProvidersBtn);
    fireEvent.change(providerInput, { target: { value: "Cloudflare" } });
    expect(providerInput).toHaveValue("cloudflare");
    expect(await screen.findByRole("option", { name: "cloudflare" })).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: /as a new name/i })).not.toBeInTheDocument();

    // New mixed-case name normalizes to lowercase and saves cleanly.
    fireEvent.change(providerInput, { target: { value: "Office-DNS" } });
    expect(providerInput).toHaveValue("office-dns");
    const newNameOption = await screen.findByRole("option", { name: "+ Use “office-dns” as a new name" });
    fireEvent.pointerDown(newNameOption);
    fireEvent.pointerUp(newNameOption);
    fireEvent.click(newNameOption);
    expect(providerInput).toHaveValue("office-dns");
    fireEvent.click(within(dialog).getByRole("button", { name: "Create upstream" }));
    await waitFor(() => expect(createdBodies).toHaveLength(1));
    expect(createdBodies[0]).toMatchObject({
      id: "office-resolver",
      operator: "office-dns",
      protocol: "udp",
      ip: "192.168.1.53",
    });

    // Reopening New upstream suggests the saved custom name case-insensitively without offering a duplicate.
    fireEvent.click(screen.getByRole("button", { name: /New upstream/i }));
    const reuseDialog = await screen.findByRole("dialog", { name: "New upstream" });
    const reuseInput = within(reuseDialog).getByLabelText("DNS provider");
    const reuseTrigger = within(reuseDialog).getByRole("button", { name: "Show DNS providers" });
    fireEvent.click(reuseTrigger);
    fireEvent.change(reuseInput, { target: { value: "OFFICE-DNS" } });
    expect(reuseInput).toHaveValue("office-dns");
    expect(await screen.findByRole("option", { name: "office-dns" })).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: /as a new name/i })).not.toBeInTheDocument();
  });
});
