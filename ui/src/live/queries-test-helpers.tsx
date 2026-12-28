import { render } from "@testing-library/react";
import { makeQueryClient } from "@/lib/query-client";
import type { Route } from "@/test/mock-api";
import { LiveApp } from "./app";

export function renderLive(path: string, opts?: { retry?: boolean }) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: opts?.retry ?? false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

export function makeLog(overrides: Partial<Record<string, unknown>> & { id: string; qname: string; decision: string }) {
  return {
    ts: "2026-11-24T01:30:00Z",
    edge: "e-home",
    boot: "boot1",
    seq: 1,
    listener: "lan",
    proto: "udp",
    source_addr: "192.0.2.15",
    device: "aa:bb:cc:dd:ee:01",
    device_key: "mac:aa:bb:cc:dd:ee:01",
    mac: "aa:bb:cc:dd:ee:01",
    network: "net-lan",
    profile: "family",
    selected: "network_profile",
    assignment: null,
    refusal: null,
    qtype: "A",
    rcode: "NOERROR",
    reason: null,
    answers: [],
    cname: [],
    targets: [],
    tc: false,
    do: false,
    truncated: false,
    answer_missing: false,
    incomplete: false,
    answer_id: null,
    cold_unchecked: [],
    ...overrides,
  };
}

export function makeTotals(fromIso: string, toIso: string, counts: Partial<Record<string, number>> = {}) {
  const fromSec = Math.floor(Date.parse(fromIso) / 1000);
  const toSec = Math.floor(Date.parse(toIso) / 1000);
  const stepS = Math.max(60, Math.floor((toSec - fromSec) / 4));
  const byDecision = {
    allow: counts.allow ?? 4,
    block: counts.block ?? 3,
    refused: counts.refused ?? 1,
    servfail: counts.servfail ?? 2,
    rewrite: counts.rewrite ?? 0,
  };
  const total = Object.values(byDecision).reduce((sum, n) => sum + n, 0);
  const buckets = [fromSec, fromSec + stepS, fromSec + stepS * 2, fromSec + stepS * 3, toSec];
  return {
    total,
    by_decision: byDecision,
    complete: true,
    from: fromIso,
    to: toIso,
    step_s: stepS,
    most: null,
    over_time: Object.entries(byDecision).map(([decision, count]) => ({
      name: "decisions",
      labels: { decision },
      edge: null,
      points: buckets.map((t, idx) => [t, idx === 1 ? count : 0]),
    })),
  };
}

export interface QueryRouteFixtureOptions {
  prependExtra?: boolean;
  edges?: unknown[];
  profiles?: unknown[];
  bundles?: unknown[];
  knownDevices?: unknown[];
}

const DEFAULT_EDGES = [
  {
    id: "e-home",
    name: "Home gateway",
    gateway_id: "dev-gw",
    status: { edge: "e-home", online: true, last_seen: "2026-11-24T02:00:00Z", conditions: [] },
  },
];

const DEFAULT_PROFILES = [{ id: "family", name: "Family", dns_name: "family" }];

const DEFAULT_BUNDLES = [
  { id: "block-common", name: "Block common", purpose: "block", feeds: [] },
  { id: "trial-strict", name: "Trial strict", purpose: "block", feeds: [] },
];

const DEFAULT_KNOWN_DEVICES = [
  { id: "dev-tablet", edge: "e-home", mac: "aa:bb:cc:dd:ee:01", name: "Family tablet", unifi_device: false },
  { id: "dev-gw", edge: "e-home", mac: "aa:bb:cc:dd:ee:ff", name: "Gateway self", unifi_device: true },
];

export function baseQueryRoutes(extra: Route[] = [], options: QueryRouteFixtureOptions = {}): Route[] {
  const defaults: Route[] = [
    {
      method: "GET",
      path: "/coverage",
      body: {
        query_logs: { retained_from: "2026-11-23T00:00:00Z", retention_s: 259200, sample_s: null },
        dnssec_results: { retained_from: "2026-11-23T00:00:00Z", retention_s: 259200, sample_s: null },
        metrics: { retained_from: "2026-11-20T00:00:00Z", retention_s: 2592000, sample_s: 300 },
        alerts: { retained_from: null, retention_s: null, sample_s: null },
      },
    },
    { method: "GET", path: "/edges", body: { items: options.edges ?? DEFAULT_EDGES, next_cursor: null } },
    { method: "GET", path: "/profiles", body: { items: options.profiles ?? DEFAULT_PROFILES, next_cursor: null } },
    {
      method: "GET",
      path: "/lookup-providers",
      body: { items: [{ id: "q9", name: "Quad9 Threat", module: "dns", category: "security" }], next_cursor: null },
    },
    { method: "GET", path: "/bundles", body: { items: options.bundles ?? DEFAULT_BUNDLES, next_cursor: null } },
    { method: "GET", path: "/unifi/known-devices", body: options.knownDevices ?? DEFAULT_KNOWN_DEVICES },
    { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
  ];
  return options.prependExtra ? [...extra, ...defaults] : [...defaults, ...extra];
}
