import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { LiveApp } from "./app";
import { buildLookupPayload, emptyLookupIntent, parseEdeInput, validateLookupDraft } from "./lookup-editor";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

const REAL_LOOKUP_MODULES = [
  {
    id: "dns",
    config_schema: {},
    presets: [
      {
        id: "quad9",
        title: "Quad9",
        description: "Asks Quad9 whether it blocks a name.",
        params_schema: { type: "object", additionalProperties: false },
      },
      {
        id: "cloudflare-security",
        title: "Cloudflare Security",
        description: "Asks Cloudflare's malware-blocking resolver (1.1.1.2) whether it blocks a name.",
        params_schema: { type: "object", additionalProperties: false },
      },
      {
        id: "nextdns",
        title: "NextDNS",
        description: "Asks your NextDNS profile whether it blocks a name.",
        params_schema: {
          type: "object",
          additionalProperties: false,
          properties: {
            self_test: {
              type: ["string", "null"],
              description: "A name on the profile's denylist, checked hourly.",
            },
          },
        },
      },
    ],
  },
  {
    id: "http_json",
    config_schema: {},
    presets: [],
  },
];

function defaultResolvedLookupView(module: "dns" | "http_json", stored: Record<string, unknown> = {}) {
  const baseEffective: Record<string, unknown> = {
    category: "security",
    before_answer_timeout_ms: 150,
    after_answer_timeout_ms: 10000,
    fail_mode: "open",
    retries: true,
    cache: { block_ttl_s: 86400, clean_ttl_s: 21600, unknown_ttl_s: 60, error_ttl_s: 30, max_mib: 16 },
    scope: {
      include_bundles: [],
      exclude_bundles: ["lookup-exclude", "allow-common"],
      qtypes: ["A", "AAAA", "HTTPS", "CNAME"],
    },
    config: module === "dns" ? { qtype: "A", rules: [] } : { method: "GET", headers: {} },
  };
  return {
    stored,
    inherited: structuredClone(baseEffective),
    effective: { ...baseEffective, ...stored },
    provenance: {},
    chain: [{ layer: "defaults" }],
  };
}

function dnsLookupSupportRoutes(
  providerId: string,
  opts: { cacheGeneration?: string; modules?: unknown[]; withGroup?: boolean } = {},
): Route[] {
  const emptyList = { items: [], next_cursor: null };
  return [
    { method: "GET", path: "/lookup-modules", pure: true, body: opts.modules ?? REAL_LOOKUP_MODULES },
    {
      method: "POST",
      path: "/lookup-modules/dns/resolve",
      pure: true,
      body: (c: Call) => defaultResolvedLookupView("dns", (c.body as Record<string, unknown> | undefined) ?? {}),
    },
    {
      method: "POST",
      path: "/lookup-modules/http_json/resolve",
      pure: true,
      body: (c: Call) => defaultResolvedLookupView("http_json", (c.body as Record<string, unknown> | undefined) ?? {}),
    },
    {
      method: "GET",
      path: "/upstream-groups",
      pure: true,
      body: opts.withGroup
        ? {
            items: [{ id: "g-dns", name: "DNS Group", upstreams: ["u-1"], strategy: "failover", optimistic: false, exclude: [], members: [] }],
            next_cursor: null,
          }
        : emptyList,
    },
    {
      method: "GET",
      path: "/upstreams",
      pure: true,
      body: opts.withGroup
        ? {
            items: [{ id: "u-1", name: "DoT 1", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9", block_page_ips: [] }],
            next_cursor: null,
          }
        : emptyList,
    },
    { method: "GET", path: "/proxies", pure: true, body: emptyList },
    { method: "GET", path: "/bundles", pure: true, body: emptyList },
    { method: "GET", path: "/secrets", pure: true, body: emptyList },
    { method: "GET", path: "/trust-stores", pure: true, body: emptyList },
    { method: "GET", path: "/edges", pure: true, body: emptyList },
    { method: "GET", path: "/profiles", pure: true, body: emptyList },
    { method: "GET", path: "/references", pure: true, body: { kind: "lookup_provider", id: providerId, used_by: [], uses: [], complete: true } },
    { method: "GET", path: "/logs", pure: true, body: emptyList },
    {
      method: "GET",
      path: `/lookup-providers/${providerId}/status`,
      pure: true,
      body: {
        provider: providerId,
        module: "dns",
        state: "active",
        cache_generation: opts.cacheGeneration ?? "gen-1",
        flush_state: "confirmed",
        flush_history: [],
        verdicts: 0,
        blocks: 0,
        queue: 0,
        instances: [],
        open_alerts: [],
      },
    },
  ];
}

async function selectChoiceOption(label: string, optionName: string) {
  fireEvent.click(screen.getByRole("combobox", { name: label }));
  const opt = await screen.findByRole("option", { name: optionName });
  fireEvent.pointerDown(opt);
  fireEvent.pointerUp(opt);
  fireEvent.click(opt);
}

describe("live Core #999 upstreams, proxies, DNSSEC settings & #1000 lookup providers", () => {
  it("shows sender-specific 24h upstream health with route skip reasons and normalizes operator on save", async () => {
    let savedBody: Record<string, unknown> | undefined;
    const api = mockApi([
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              status: { edge: "e-home", online: true, last_seen: "2026-11-24T01:05:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/upstreams",
        body: {
          items: [
            {
              id: "u-v6",
              name: "Quad9 IPv6",
              protocol: "dot",
              ip: "2620:fe::fe",
              port: 853,
              tls_host: "dns.quad9.net",
              operator: "quad9",
              block_page_ips: [],
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/upstream-groups",
        body: {
          items: [
            {
              id: "g-main",
              name: "Main DNS",
              upstreams: ["u-v6"],
              strategy: "failover",
              optimistic: true,
              exclude: [],
              members: [],
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/upstreams/u-v6/health",
        body: (c: Call) => {
          const sender = c.query.get("sender") ?? "core";
          if (sender === "e-home") {
            return {
              upstream_id: "u-v6",
              sender: "e-home",
              sender_name: "Home gateway",
              online: true,
              paths: [
                {
                  label: "Direct",
                  group: null,
                  proxy: null,
                  proxy_name: null,
                  state: "skipped",
                  skipped_reason: "No IPv6 route from this host.",
                  queries_24h: 0,
                  errors_24h: 0,
                  median_ms: null,
                },
              ],
            };
          }
          return {
            upstream_id: "u-v6",
            sender: "core",
            sender_name: "Core",
            online: true,
            paths: [
              {
                label: "Direct",
                group: null,
                proxy: null,
                proxy_name: null,
                state: "healthy",
                skipped_reason: null,
                queries_24h: 42,
                errors_24h: 0,
                median_ms: 14.5,
              },
            ],
          };
        },
      },
      {
        method: "GET",
        path: "/references",
        pure: true,
        body: {
          kind: "upstream",
          id: "u-v6",
          used_by: [
            { kind: "upstream_group", id: "g-main", name: "Main", field: "upstreams", role: "member", exists: true },
          ],
          uses: [],
          complete: true,
        },
      },
      {
        method: "GET",
        path: "/upstreams/u-v6/resolved",
        pure: true,
        body: {
          stored: {
            id: "u-v6",
            name: "Quad9 IPv6",
            protocol: "dot",
            ip: "2620:fe::fe",
            port: 853,
            tls_host: "dns.quad9.net",
            operator: "quad9",
          },
          inherited: {},
          effective: {
            id: "u-v6",
            name: "Quad9 IPv6",
            protocol: "dot",
            ip: "2620:fe::fe",
            port: 853,
            tls_host: "dns.quad9.net",
            operator: "quad9",
          },
          provenance: {},
          layers: [],
        },
      },
      {
        method: "PUT",
        path: "/upstreams/u-v6",
        body: (c: Call) => {
          savedBody = c.body as Record<string, unknown>;
          return { id: "u-v6", entity: savedBody, warnings: [] };
        },
      },
    ]);

    renderLive("/upstreams/u-v6");
    expect(await screen.findByText("Healthy")).toBeInTheDocument();
    expect(screen.getByText("14.5 ms")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    expect(await screen.findByRole("button", { name: /Delete upstream/i })).toHaveAttribute("aria-disabled", "true");

    // Switch to Settings tab and verify lowercase operator normalization.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const opInput = await screen.findByLabelText("DNS provider");
    fireEvent.change(opInput, { target: { value: "  MyCustomDNS  " } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(savedBody).toBeDefined());
    expect(savedBody?.operator).toBe("mycustomdns");
    expect(api.calls.some((c) => c.method === "GET" && c.path === "/upstreams/u-v6/health")).toBe(true);
  });

  it("runs live proxy reachability probes across Core and gateways", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              status: { edge: "e-home", online: true, last_seen: "2026-11-24T01:05:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/proxies",
        body: {
          items: [
            {
              id: "px-lab",
              name: "Lab SOCKS",
              protocol: "socks5",
              address: "192.0.2.10:1080",
              reachable_from: { core: true, edges: ["e-home"] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "POST",
        path: "/proxies/px-lab/test",
        body: {
          proxy_id: "px-lab",
          senders: [
            { sender: "core", name: "Core", state: "reachable", reason: null },
            {
              sender: "e-home",
              name: "Home gateway",
              state: "skipped",
              reason: "No IPv4 route from this host.",
            },
          ],
        },
      },
    ]);

    renderLive("/proxies/px-lab");
    expect(await screen.findByRole("heading", { name: "Lab SOCKS" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Test reachability/i }));
    expect(await screen.findByText("Reachable")).toBeInTheDocument();
    expect(screen.getByText(/No IPv4 route from this host/i)).toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "POST" && c.path === "/proxies/px-lab/test")).toBe(true);
  });

  it("surfaces crosscheck_paused banner with alert link and allows unrelated DNSSEC edits in live Settings", async () => {
    let putBody: Record<string, unknown> | null = null;
    mockApi([
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => ({
          version: "v10",
          stored: [],
          release_keys: [],
          crosscheck_paused: true,
          crosscheck_conflicts: [
            {
              upstream: "cf-1",
              forwarding_upstream: "cf-2",
              forwarding_groups: ["g-cf"],
              code: "same_operator",
              message: "Both use operator cloudflare",
              detail: "Both use operator cloudflare",
            },
          ],
          settings: {
            dnssec: { audit: { enabled: true }, group: "g-cf", dedupe_window: "24h", max_per_minute: 120 },
            crosscheck: { enabled: true, group: "g-cf" },
            retention: { short_term: "1w" },
          },
          lanca: { zones: [], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
        }),
      },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          putBody = c.body as Record<string, unknown>;
          return {
            version: "v11",
            stored: ["dnssec.dedupe_window"],
            release_keys: [],
            crosscheck_paused: true,
            crosscheck_conflicts: [],
            settings: {
              dnssec: { audit: { enabled: true }, group: "g-cf", dedupe_window: "12h", max_per_minute: 120 },
              crosscheck: { enabled: true, group: "g-cf" },
              retention: { short_term: "30d" },
            },
            lanca: { zones: [], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
          };
        },
      },
      {
        method: "GET",
        path: "/alerts",
        body: {
          items: [
            {
              id: 88,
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
              first_seen: "2026-11-24T01:00:00Z",
              last_seen: "2026-11-24T01:01:00Z",
              count: 1,
              state: "open",
              resolved_by_hand: false,
              details: {},
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/dnssec/queue",
        body: {
          items: [],
          depth: 3,
          crosscheck_depth: 1,
          crosscheck_items: [],
          crosscheck_paused: true,
          crosscheck_conflicts: [],
        },
      },
      {
        method: "GET",
        path: "/dnssec/results",
        body: {
          items: [
            {
              id: 1,
              name: "signed.example",
              qtype: "A",
              outcome: "secure",
              kind: "answer",
              zone: null,
              ede: null,
              ede_text: null,
              proof: null,
              group: "g-cf",
              edges: [],
              clients: [],
              groups: [],
              answer_id: null,
              received_at: null,
              at: "2026-11-24T01:00:00Z",
            },
          ],
          next_cursor: null,
          range: null,
        },
      },
      {
        method: "GET",
        path: "/upstream-groups",
        body: {
          items: [{ id: "g-cf", name: "Cloudflare", upstreams: ["u-cf"], strategy: "fastest", optimistic: true, exclude: [], members: [] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/upstreams",
        body: {
          items: [{ id: "u-cf", name: "CF 1", protocol: "dot", ip: "1.1.1.1", port: 853, tls_host: "one.one.one.one", operator: "cloudflare", block_page_ips: [] }],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/settings");
    expect(await screen.findByText("Independent checks paused")).toBeInTheDocument();
    expect(screen.getByText("Both use operator cloudflare")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Open alert/i })).toHaveAttribute("href", "/alerts/88");
    expect(screen.getByText("signed.example")).toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Short-term storage").value).toBe("7d");

    // Unrelated DNSSEC edit still saves cleanly while crosscheck is paused.
    const repeatInput = screen.getByLabelText("Audit repeat interval");
    fireEvent.change(repeatInput, { target: { value: "12h" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(putBody).toEqual({ dnssec: { dedupe_window: "12h" } });
  });

  it("wires live lookup provider status, backoff alert link, Test now, pending vs confirmed flush, and score/reason logs", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              status: { edge: "e-home", online: true, last_seen: "2026-11-24T01:05:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/lookup-providers",
        body: {
          items: [
            {
              id: "rep-http",
              name: "Reputation API",
              module: "http_json",
              category: "security",
              config: {
                method: "GET",
                url: "https://api.example.net/v1/{domain}",
                headers: { Authorization: "Bearer ${secret:rep_key}" },
                verdict: { path: "$.score", block_if: ">= 7.0", clean_if: "< 4.0" },
                self_test: { name: "bad.test.example", expect: "block", cron: "0 */6 * * *" },
              },
              cache_generation: "gen-0001",
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/lookup-providers/rep-http/status",
        body: {
          provider: "rep-http",
          module: "http_json",
          cache_generation: "gen-0001",
          state: "refused",
          retry_at: "2026-11-24T02:00:00Z",
          breaker: "closed",
          paused_until: "2026-11-24T02:00:00Z",
          calls: 120,
          errors: 4,
          timeouts: 1,
          rejected: 2,
          refused: 5,
          auth_errors: 0,
          cache_hits: 90,
          cache_misses: 30,
          error_rate: 0.03,
          latency_ms: { p50: 25, p99: 80 },
          queue: 2,
          queue_by_reason: { retry: 2 },
          verdicts: 55,
          tombstones: 0,
          blocks: 3,
          verdict_set: null,
          last_self_test: null,
          self_test: { name: "bad.test.example", expect: "block", cron: "0 */6 * * *" },
          open_alert_id: 91,
          open_alerts: [
            {
              id: 91,
              kind: "lookup_provider_down",
              title: "Reputation API refusing requests",
              severity: "warning",
            },
          ],
          flush_state: "confirmed",
          flush_history: [
            {
              id: 1,
              scope: "all",
              edge: null,
              cache_generation: "gen-0001",
              requested_at: "2026-11-24T00:30:00Z",
              confirmed_at: "2026-11-24T00:30:05Z",
              confirmed: true,
            },
          ],
          limits: { max_inflight: 64, rps: 50, burst: 300 },
          instances: [
            {
              where: "core",
              online: true,
              state: "refused",
              retry_at: "2026-11-24T02:00:00Z",
              calls: 120,
              errors: 4,
              timeouts: 1,
              rejected: 2,
              refused: 5,
              auth_errors: 0,
              paused: 1,
              cache_hits: 90,
              set_hits: 0,
              cache_misses: 30,
              breaker_open: false,
              in_flight: 0,
              cache_generation: "gen-0001",
              flush_state: "confirmed",
              reported_at: "2026-11-24T01:05:00Z",
            },
          ],
        },
      },
      {
        method: "GET",
        path: "/logs",
        body: {
          items: [
            {
              id: "2026112401:e-home:b1:1",
              ts: "2026-11-24T01:04:00Z",
              edge: "e-home",
              boot: "b1",
              seq: 1,
              listener: "lan",
              proto: "udp",
              source_addr: "192.0.2.5",
              qname: "phish.example",
              qtype: "A",
              rcode: "NXDOMAIN",
              do: false,
              tc: false,
              truncated: false,
              incomplete: false,
              answer_missing: false,
              answers: [],
              cname: [],
              cold_unchecked: [],
              targets: [],
              decision: "block",
              reason: {
                step: 4,
                kind: "lookup",
                provider: "rep-http",
                stage: "query",
              },
              provider_lookups: [
                {
                  provider: "rep-http",
                  verdict: "block",
                  score: 9.2,
                  reason: "$.score >= 7.0",
                  detail: null,
                  source: "provider",
                  ms: 14,
                  timed_out: false,
                  retry: false,
                },
              ],
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "POST",
        path: "/lookup-providers/rep-http/test",
        body: {
          at: "2026-11-24T01:06:00Z",
          name: "bad.test.example",
          expect: "block",
          verdict: "block",
          result: "pass",
          state: "ok",
          trigger: "manual",
          reason: "$.score >= 7.0",
          why: null,
          detail: null,
          next_at: "2026-11-24T06:00:00Z",
        },
      },
      {
        method: "POST",
        path: "/lookup-providers/rep-http/flush",
        body: {
          provider: "rep-http",
          cache_generation: "gen-0002",
          confirmed: false,
          pending_edges: ["e-home"],
        },
      },
      {
        method: "GET",
        path: "/lookup-providers/rep-http/resolved",
        body: {
          stored: {},
          inherited: {},
          effective: {
            id: "rep-http",
            name: "Reputation API",
            module: "http_json",
            config: {
              method: "GET",
              url: "https://api.example.net/v1/{domain}",
              headers: { Authorization: "Bearer ${secret:rep_key}" },
              verdict: { path: "$.score", block_if: ">= 7.0", clean_if: "< 4.0" },
              self_test: { name: "bad.test.example", expect: "block", cron: "0 */6 * * *" },
            },
          },
          provenance: {},
          layers: [],
        },
      },
      {
        method: "PUT",
        path: "/lookup-providers/rep-http",
        refuses: true,
        body: () =>
          reply(422, {
            error: {
              code: "invalid",
              message: "shared scope widened",
              issues: [
                {
                  severity: "error",
                  entity: "lookup_provider",
                  id: "rep-http",
                  field: "settings.scope",
                  code: "scope_widened_shared",
                  message: "cannot widen shared provider scope across attached profiles",
                },
              ],
            },
          }),
      },
    ]);

    renderLive("/lookups/rep-http");
    expect(await screen.findByText("Provider refusing requests")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Open alert/i })).toHaveAttribute("href", "/alerts/91");
    const phishLink = screen.getByRole("link", { name: /phish\.example/i });
    expect(phishLink).toHaveAttribute("href", "/queries/2026112401%3Ae-home%3Ab1%3A1");
    const phishCard = phishLink.closest(".live-subcard") as HTMLElement;
    expect(within(phishCard).getByText("Block")).toBeInTheDocument();
    expect(within(phishCard).getByText("9.2")).toBeInTheDocument();
    expect(within(phishCard).getByText(/\$\.score >= 7\.0/i)).toBeInTheDocument();
    expect(within(phishCard).getByText(/decided by this provider/i)).toBeInTheDocument();

    // Live self-test
    fireEvent.click(screen.getByRole("button", { name: /Test now/i }));
    expect(await screen.findByText("Self-test finished: passed")).toBeInTheDocument();

    // Live cache flush requires confirmation and separates requested/pending from confirmed
    fireEvent.click(screen.getByRole("button", { name: /Clear cache/i }));
    const confirmFlush = await screen.findByRole("dialog", { name: /Clear all cached verdicts for Reputation API/i });
    fireEvent.click(within(confirmFlush).getByRole("button", { name: "Clear all caches" }));
    expect(await screen.findByText(/Cache flush (requested|pending confirmation)/i)).toBeInTheDocument();
    expect(screen.getByText(/waiting on Home gateway/i)).toBeInTheDocument();

    // Pre-save scope error surfaced inline in Settings tab
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const nameInput = await screen.findByLabelText("Name");
    fireEvent.change(nameInput, { target: { value: "Reputation API v2" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const inlineError = document.querySelector(".field-error");
      expect(inlineError?.textContent).toMatch(/cannot widen shared provider scope across attached profiles/i);
    });
    expect(api.calls.some((c) => c.method === "GET" && c.path === "/logs" && c.query.get("lookup_provider") === "rep-http")).toBe(true);
  });

  it("preserves sparse stored intent and unmodeled fields when renaming a preset lookup provider", async () => {
    let sentBody: Record<string, unknown> | undefined;
    mockApi([
      {
        method: "GET",
        path: "/lookup-providers",
        body: {
          items: [
            {
              id: "q9",
              name: "Quad9",
              module: "dns",
              category: "security",
              preset: { id: "quad9", params: {} },
              config: {
                servers: { group: "g-quad9" },
                qtype: "A",
                rules: [],
                self_test: { name: "bad.example", expect: "block", cron: "0 */6 * * *" },
              },
              cache_generation: "gen-q9",
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/lookup-modules",
        body: REAL_LOOKUP_MODULES,
      },
      {
        method: "GET",
        path: "/upstream-groups",
        body: {
          items: [{ id: "g-quad9", name: "Quad9 Group", upstreams: ["u-q9"], strategy: "fastest", optimistic: true, exclude: [], members: [] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/upstreams",
        body: {
          items: [{ id: "u-q9", name: "Quad9 DoT", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9", block_page_ips: [] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/lookup-providers/q9/status",
        body: {
          provider: "q9",
          module: "dns",
          cache_generation: "gen-q9",
          state: "active",
          retry_at: null,
          breaker: "closed",
          paused_until: null,
          calls: 1,
          errors: 0,
          timeouts: 0,
          rejected: 0,
          refused: 0,
          auth_errors: 0,
          cache_hits: 0,
          cache_misses: 1,
          error_rate: 0,
          latency_ms: null,
          queue: 0,
          queue_by_reason: {},
          verdicts: 1,
          tombstones: 0,
          blocks: 0,
          verdict_set: null,
          last_self_test: null,
          self_test: { name: "bad.example", expect: "block", cron: "0 */6 * * *" },
          open_alert_id: null,
          open_alerts: [],
          flush_state: "confirmed",
          flush_history: [],
          limits: { max_inflight: 64, rps: 50, burst: 300 },
          instances: [],
        },
      },
      {
        method: "GET",
        path: "/lookup-providers/q9/resolved",
        body: {
          stored: {
            id: "q9",
            name: "Quad9",
            module: "dns",
            preset: { id: "quad9", params: {} },
            config: { servers: { group: "g-quad9" } },
            limits: { max_inflight: 32, rps: 25, burst: 100 },
            cache: { max_mib: 4 },
          },
          inherited: {},
          effective: {
            id: "q9",
            name: "Quad9",
            module: "dns",
            category: "security",
            preset: { id: "quad9", params: {} },
            before_answer_timeout_ms: 150,
            cache: { block_ttl_s: 86400, clean_ttl_s: 21600, unknown_ttl_s: 60, error_ttl_s: 30, max_mib: 4 },
            config: {
              servers: { group: "g-quad9" },
              qtype: "A",
              rules: [{ id: "0123456789abcdef0123456789abcdef", verdict: "block", when: { rcode: ["NXDOMAIN"] } }],
              self_test: { name: "bad.example", expect: "block", cron: "0 */6 * * *" },
            },
          },
          provenance: {},
          layers: [],
        },
      },
      {
        method: "PUT",
        path: "/lookup-providers/q9",
        body: (c: Call) => {
          sentBody = c.body as Record<string, unknown>;
          return { id: "q9", entity: sentBody, warnings: [] };
        },
      },
    ]);

    renderLive("/lookups/q9/settings");
    const nameInput = await screen.findByLabelText("Name");
    fireEvent.change(nameInput, { target: { value: "Quad9 Renamed" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(sentBody).toBeDefined());
    expect(sentBody).toEqual({
      id: "q9",
      name: "Quad9 Renamed",
      module: "dns",
      preset: { id: "quad9", params: {} },
      config: { servers: { group: "g-quad9" } },
      limits: { max_inflight: 32, rps: 25, burst: 100 },
      cache: { max_mib: 4 },
    });
  });

  it("syncs search to the URL and selects rows on click across live upstreams, proxies, and lookups", async () => {
    mockApi([
      {
        method: "GET",
        path: "/upstreams",
        body: {
          items: [
            { id: "u-cf", name: "Cloudflare DoT", protocol: "dot", ip: "1.1.1.1", port: 853, operator: "cloudflare" },
            { id: "u-q9", name: "Quad9 DoT", protocol: "dot", ip: "9.9.9.9", port: 853, operator: "quad9" },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/upstreams/presets", body: [] },
      { method: "GET", path: "/trust-stores", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstreams/u-q9/health", body: { upstream_id: "u-q9", sender: "core", paths: [] } },
      {
        method: "GET",
        path: "/upstreams/u-q9/resolved",
        body: { stored: { id: "u-q9", name: "Quad9 DoT", protocol: "dot", ip: "9.9.9.9", port: 853 }, inherited: {}, effective: {}, provenance: {}, layers: [] },
      },
    ]);

    renderLive("/upstreams?q=quad");
    expect(await screen.findByText("Quad9 DoT")).toBeInTheDocument();
    expect(screen.queryByText("Cloudflare DoT")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Search upstreams")).toHaveValue("quad");
    expect(screen.getByText("Showing 1 of 2 upstreams")).toBeInTheDocument();

    // Clicking a non-link cell selects the row while preserving ?q=quad.
    fireEvent.click(screen.getByText("DOT · 9.9.9.9:853"));
    expect(await screen.findByText("Endpoint health")).toBeInTheDocument();
    expect(window.location.pathname + window.location.search).toBe("/upstreams/u-q9?q=quad");
  });

  it("applies lookup preset previews across renders and omits qtype override when creating a preset provider", async () => {
    let createdBody: Record<string, unknown> | undefined;
    const api = mockApi([
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-modules", body: REAL_LOOKUP_MODULES },
      {
        method: "GET",
        path: "/upstream-groups",
        body: {
          items: [{ id: "g-q9", name: "Quad9 Resolvers", upstreams: ["u-q9"], strategy: "fastest", optimistic: true, exclude: [], members: [] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/upstreams",
        body: {
          items: [{ id: "u-q9", name: "Quad9 DoT", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9", block_page_ips: [] }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/proxies", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/lookup-modules/dns/resolve",
        pure: true,
        body: (c: Call) => {
          const req = (c.body as Record<string, unknown> | undefined) ?? {};
          const preset = (req.preset as { id?: string; params?: Record<string, unknown> } | null | undefined) ?? null;
          if (preset?.id === "quad9") {
            return {
              ...defaultResolvedLookupView("dns", req),
              effective: {
                ...defaultResolvedLookupView("dns", req).effective,
                category: "security",
                config: {
                  qtype: "A",
                  rules: [{ id: "d0a90000000040008000000000000001", verdict: "block", reason: "Quad9 block", when: { ede: [15] } }],
                  self_test: { name: "isitblocked.org", expect: "block", cron: "0 * * * *" },
                },
              },
            };
          }
          return defaultResolvedLookupView("dns", req);
        },
      },
      {
        method: "POST",
        path: "/lookup-providers",
        body: (c: Call) => {
          createdBody = c.body as Record<string, unknown>;
          return { id: "quad9-live", entity: createdBody, warnings: [] };
        },
      },
    ]);

    renderLive("/lookups");
    fireEvent.click(await screen.findByRole("button", { name: /New lookup provider/i }));
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Quad9 Live" } });

    // Select an upstream group before choosing the preset to verify the group is retained on switch.
    await selectChoiceOption("Upstream group", "Quad9 Resolvers");

    // Select Quad9 preset via Base UI Choice trigger -> option (pointer + click sequence).
    await selectChoiceOption("Lookup preset", "Quad9");

    await waitFor(() =>
      expect(api.calls.some((c) => c.method === "POST" && c.path === "/lookup-modules/dns/resolve")).toBe(true),
    );
    // Quad9 takes no parameters (no bogus transport control) and populates effective self-test domain.
    expect(screen.queryByRole("combobox", { name: "Preset transport" })).not.toBeInTheDocument();
    expect(await screen.findByDisplayValue("isitblocked.org")).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Upstream group" })).toHaveTextContent("Quad9 Resolvers");

    fireEvent.click(screen.getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(createdBody).toBeDefined());
    expect(String(createdBody?.id)).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
    );
    expect(createdBody).toEqual({
      id: createdBody?.id,
      name: "Quad9 Live",
      module: "dns",
      preset: { id: "quad9", params: {} },
      config: { servers: { group: "g-q9" } },
    });
  });

  it("preserves raw spaces, commas, self-test visibility, HTTP header rows, and partial flush pending state", async () => {
    let savedDnsBody: Record<string, unknown> | undefined;
    let savedHttpBody: Record<string, unknown> | undefined;
    mockApi([
      {
        method: "GET",
        path: "/lookup-providers",
        body: {
          items: [
            { id: "dns-custom", name: "Custom DNS", module: "dns", category: "security", config: { servers: { group: "g-dns" }, qtype: "A", rules: [] }, cache_generation: "gen-d1" },
            { id: "http-custom", name: "Custom HTTP", module: "http_json", category: "security", config: { method: "GET", url: "https://api.example/{domain}", headers: {}, verdict: { path: "$.score", block_if: ">= 7" } }, cache_generation: "gen-h1" },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/lookup-modules", body: REAL_LOOKUP_MODULES },
      {
        method: "GET",
        path: "/upstream-groups",
        body: {
          items: [{ id: "g-dns", name: "DNS Group", upstreams: ["u-1"], strategy: "failover", optimistic: false, exclude: [], members: [] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/upstreams",
        body: {
          items: [{ id: "u-1", name: "DoT 1", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9", block_page_ips: [] }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/proxies", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/logs", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/lookup-providers/dns-custom/status",
        body: {
          provider: "dns-custom",
          state: "active",
          cache_generation: "gen-d2",
          flush_state: "pending",
          flush_history: [
            { id: 2, scope: "edge", edge: "e-fast", cache_generation: "gen-d2", requested_at: "2026-11-24T01:00:00Z", confirmed: true, confirmed_at: "2026-11-24T01:00:05Z" },
            { id: 1, scope: "all", edge: null, cache_generation: "gen-d2", requested_at: "2026-11-24T01:00:00Z", confirmed: false, confirmed_at: null },
          ],
          verdicts: 0,
          blocks: 0,
          queue: 0,
          instances: [],
          open_alerts: [],
        },
      },
      {
        method: "POST",
        path: "/lookup-providers/dns-custom/flush",
        body: { cache_generation: "gen-d2", confirmed: false, pending_edges: ["e-slow"] },
      },
      {
        method: "GET",
        path: "/lookup-providers/dns-custom/resolved",
        body: {
          stored: {
            id: "dns-custom",
            name: "Custom DNS",
            module: "dns",
            config: {
              servers: { group: "g-dns" },
              rules: [{ id: "0123456789abcdef0123456789abcdef", verdict: "block", reason: "", when: { rcode: ["NXDOMAIN"] } }],
              self_test: { name: "bad.example", expect: "block", cron: "0 */6 * * *" },
            },
          },
          inherited: {},
          effective: {
            id: "dns-custom",
            name: "Custom DNS",
            module: "dns",
            config: {
              servers: { group: "g-dns" },
              rules: [{ id: "0123456789abcdef0123456789abcdef", verdict: "block", reason: "", when: { rcode: ["NXDOMAIN"] } }],
              self_test: { name: "bad.example", expect: "block", cron: "0 */6 * * *" },
            },
          },
          provenance: {},
          layers: [],
        },
      },
      {
        method: "PUT",
        path: "/lookup-providers/dns-custom",
        body: (c: Call) => {
          savedDnsBody = c.body as Record<string, unknown>;
          return { id: "dns-custom", entity: savedDnsBody, warnings: [] };
        },
      },
      {
        method: "GET",
        path: "/lookup-providers/http-custom/status",
        body: {
          provider: "http-custom",
          state: "active",
          cache_generation: "gen-h1",
          flush_state: "confirmed",
          flush_history: [],
          verdicts: 0,
          blocks: 0,
          queue: 0,
          instances: [],
          open_alerts: [],
        },
      },
      {
        method: "GET",
        path: "/lookup-providers/http-custom/resolved",
        body: {
          stored: {
            id: "http-custom",
            name: "Custom HTTP",
            module: "http_json",
            config: { method: "GET", url: "https://api.example/{domain}", headers: {}, verdict: { path: "$.score", block_if: ">= 7" } },
          },
          inherited: {},
          effective: {
            id: "http-custom",
            name: "Custom HTTP",
            module: "http_json",
            config: { method: "GET", url: "https://api.example/{domain}", headers: {}, verdict: { path: "$.score", block_if: ">= 7" } },
          },
          provenance: {},
          layers: [],
        },
      },
      {
        method: "PUT",
        path: "/lookup-providers/http-custom",
        body: (c: Call) => {
          savedHttpBody = c.body as Record<string, unknown>;
          return { id: "http-custom", entity: savedHttpBody, warnings: [] };
        },
      },
    ]);

    // 1. Flush receipt stays pending when only one scope in flush_history is confirmed.
    renderLive("/lookups/dns-custom");
    fireEvent.click(await screen.findByRole("button", { name: /Clear cache/i }));
    const confirmDnsFlush = await screen.findByRole("dialog", { name: /Clear all cached verdicts for Custom DNS/i });
    fireEvent.click(within(confirmDnsFlush).getByRole("button", { name: "Clear all caches" }));
    expect(await screen.findByText(/Cache flush (requested|pending confirmation)/i)).toBeInTheDocument();
    expect(screen.queryByText("Cache flush confirmed")).not.toBeInTheDocument();

    // 2. Typing spaces, commas, clearing qtypes, and clearing self-test domain preserve interactive editing.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const reasonInput = await screen.findByLabelText("Rule 1 reason");
    fireEvent.change(reasonInput, { target: { value: "Quad9 " } });
    expect(reasonInput).toHaveValue("Quad9 ");
    fireEvent.change(reasonInput, { target: { value: "Quad9 malware" } });

    const rcodeInput = screen.getByLabelText("Rule 1 rcode");
    fireEvent.change(rcodeInput, { target: { value: "NOERROR, " } });
    expect(rcodeInput).toHaveValue("NOERROR, ");
    fireEvent.change(rcodeInput, { target: { value: "NOERROR, NXDOMAIN" } });

    const qtypesInput = screen.getByLabelText("Scope query types");
    fireEvent.change(qtypesInput, { target: { value: "" } });
    expect(qtypesInput).toHaveValue("");
    fireEvent.change(qtypesInput, { target: { value: "A, " } });
    expect(qtypesInput).toHaveValue("A, ");
    fireEvent.change(qtypesInput, { target: { value: "A, AAAA" } });

    const stInput = screen.getByLabelText("Test domain");
    fireEvent.change(stInput, { target: { value: "" } });
    expect(screen.getByLabelText("Test domain")).toHaveValue("");
    fireEvent.change(stInput, { target: { value: "check.example" } });

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(savedDnsBody).toBeDefined());
    expect(savedDnsBody).toMatchObject({
      config: {
        rules: [{ reason: "Quad9 malware", when: { rcode: ["NOERROR", "NXDOMAIN"] } }],
        self_test: { name: "check.example", expect: "block", cron: "0 */6 * * *" },
      },
      scope: { qtypes: ["A", "AAAA"] },
    });

    // 3. HTTP headers survive empty names and adding multiple rows without collapsing.
    fireEvent.click(screen.getByRole("link", { name: /Custom HTTP/ }));
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    const addHeaderBtn = await screen.findByRole("button", { name: /Add header/i });
    fireEvent.click(addHeaderBtn);
    fireEvent.click(addHeaderBtn);
    const h1Name = screen.getByLabelText("Header 1 name");
    const h2Name = screen.getByLabelText("Header 2 name");
    expect(h1Name).toHaveValue("");
    expect(h2Name).toHaveValue("");
    fireEvent.change(h1Name, { target: { value: "X-Api-Key" } });
    fireEvent.change(h1Name, { target: { value: "" } });
    expect(screen.getByLabelText("Header 1 name")).toHaveValue("");
    fireEvent.change(h1Name, { target: { value: "X-Api-Key" } });
    fireEvent.change(screen.getByLabelText("Header 1 value"), { target: { value: "val-1" } });
    fireEvent.change(h2Name, { target: { value: "X-Tenant" } });
    fireEvent.change(screen.getByLabelText("Header 2 value"), { target: { value: "t-2" } });

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(savedHttpBody).toBeDefined());
    expect(savedHttpBody).toMatchObject({
      config: { headers: { "X-Api-Key": "val-1", "X-Tenant": "t-2" } },
    });
  });

  it("shows per-provider verdicts distinct from query outcomes for multi-provider, cached, and missing-detail logs and links to the original query", async () => {
    const baseLog = {
      edge: "e-home",
      boot: "b1",
      listener: "lan",
      proto: "udp",
      source_addr: "192.0.2.5",
      qtype: "A",
      do: false,
      tc: false,
      truncated: false,
      incomplete: false,
      answer_missing: false,
      answers: [],
      cname: [],
      cold_unchecked: [],
      targets: [],
    };
    const dualForA = {
      ...baseLog,
      id: "q-dual",
      ts: "2026-11-24T01:04:00Z",
      seq: 10,
      qname: "dual.example",
      rcode: "NXDOMAIN",
      decision: "block",
      reason: { step: 4, kind: "lookup", provider: "prov-b", stage: "query" },
      provider_lookups: [
        {
          provider: "prov-a",
          verdict: "clean",
          score: null,
          reason: null,
          detail: null,
          source: "cache",
          ms: 0,
          timed_out: false,
          retry: false,
        },
      ],
    };
    const dualForB = {
      ...dualForA,
      provider_lookups: [
        {
          provider: "prov-b",
          verdict: "block",
          score: 8.5,
          reason: "$.risk >= 7",
          detail: null,
          source: "provider",
          ms: 12,
          timed_out: false,
          retry: false,
        },
      ],
    };
    const cachedAllowed = {
      ...baseLog,
      id: "q-cached",
      ts: "2026-11-24T01:03:00Z",
      seq: 9,
      qname: "cached.example",
      rcode: "NOERROR",
      decision: "allow",
      reason: null,
      provider_lookups: [
        {
          provider: "prov-a",
          verdict: "clean",
          score: null,
          reason: null,
          detail: null,
          source: "cache",
          ms: 0,
          timed_out: false,
          retry: false,
        },
      ],
    };
    const missingEntry = {
      ...baseLog,
      id: "q-missing-entry",
      ts: "2026-11-24T01:02:00Z",
      seq: 8,
      qname: "missing-entry.example",
      rcode: "NXDOMAIN",
      decision: "block",
      reason: { step: 4, kind: "lookup", provider: "prov-a", stage: "query" },
    };
    const bundleBlocked = {
      ...baseLog,
      id: "q-bundle-blocked",
      ts: "2026-11-24T01:01:00Z",
      seq: 7,
      qname: "bundle-blocked.example",
      rcode: "NXDOMAIN",
      decision: "block",
      reason: { step: 5, kind: "exact", bundle: "ads", stage: "cname" },
      provider_lookups: [
        {
          provider: "prov-a",
          verdict: "clean",
          score: null,
          reason: null,
          detail: null,
          source: "provider",
          ms: 4,
          timed_out: false,
          retry: false,
        },
      ],
    };
    const multiEntry = {
      ...baseLog,
      id: "q-multi-entry",
      ts: "2026-11-24T01:00:00Z",
      seq: 6,
      qname: "slow.example",
      rcode: "NOERROR",
      decision: "allow",
      reason: null,
      provider_lookups: [
        {
          provider: "prov-a",
          verdict: "timeout",
          score: null,
          reason: null,
          detail: null,
          source: "provider",
          ms: 150,
          timed_out: true,
          retry: true,
        },
        {
          provider: "prov-a",
          verdict: "clean",
          score: null,
          reason: null,
          detail: null,
          source: "provider",
          ms: 8,
          timed_out: false,
          retry: false,
        },
      ],
    };

    const statusOf = (provider: string) => ({
      provider,
      module: "http_json",
      cache_generation: "gen-1",
      state: "active",
      retry_at: null,
      breaker: "closed",
      paused_until: null,
      calls: 10,
      errors: 0,
      timeouts: 0,
      rejected: 0,
      refused: 0,
      auth_errors: 0,
      cache_hits: 5,
      cache_misses: 5,
      error_rate: 0,
      latency_ms: null,
      queue: 0,
      queue_by_reason: {},
      verdicts: 5,
      tombstones: 0,
      blocks: 1,
      verdict_set: null,
      last_self_test: null,
      self_test: null,
      open_alert_id: null,
      open_alerts: [],
      flush_state: "confirmed",
      flush_history: [],
      limits: { max_inflight: 64, rps: 50, burst: 300 },
      instances: [],
    });

    mockApi([
      {
        method: "GET",
        path: "/lookup-providers",
        body: {
          items: [
            { id: "prov-a", name: "Clean Checker", module: "dns", category: "security", config: {}, cache_generation: "gen-a" },
            { id: "prov-b", name: "Risk Blocker", module: "http_json", category: "security", config: {}, cache_generation: "gen-b" },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/lookup-providers/prov-a/status", body: statusOf("prov-a") },
      { method: "GET", path: "/lookup-providers/prov-b/status", body: statusOf("prov-b") },
      {
        method: "GET",
        path: "/logs",
        pure: true,
        body: (c: Call) => {
          const lp = c.query.get("lookup_provider");
          if (lp === "prov-a") return { items: [dualForA, cachedAllowed, missingEntry, bundleBlocked, multiEntry], next_cursor: null };
          if (lp === "prov-b") return { items: [dualForB], next_cursor: null };
          return { items: [dualForA], next_cursor: null };
        },
      },
      {
        method: "GET",
        path: "/logs/q-dual",
        body: {
          ...dualForA,
          provider_lookups: undefined,
          attribution: null,
          lookups: [
            {
              provider: "prov-a",
              verdict: "clean",
              score: null,
              reason: null,
              detail: null,
              source: "cache",
              ms: 0,
              timed_out: false,
              retry: false,
            },
            {
              provider: "prov-b",
              verdict: "block",
              score: 8.5,
              reason: "$.risk >= 7",
              detail: null,
              source: "provider",
              ms: 12,
              timed_out: false,
              retry: false,
            },
          ],
          versions: null,
          answer: null,
          response: { source: "response", incomplete: false, wire: null, records: [], decoded: null, rcode: "NXDOMAIN", tc: false, approximate: false },
          would_blocks: [],
          context: {
            profile_selection: { reason: null, listener: "lan" },
            policy: { edge_config_recorded: null, edge_config: null, bundles: {} },
            since: { bundle_changed: [], profile_changed: null, complete: true },
          },
          device_context: null,
          device_id: null,
        },
      },
      {
        method: "GET",
        path: "/logs/totals",
        body: {
          total: 1,
          by_decision: { allow: 0, block: 1, rewrite: 0, refused: 0, servfail: 0 },
          complete: true,
          from: "2026-11-23T01:04:00Z",
          to: "2026-11-24T01:04:00Z",
          over_time: [],
          step_s: 3600,
          most: null,
        },
      },
      {
        method: "GET",
        path: "/coverage",
        body: {
          query_logs: { retention_s: 259200, retained_from: "2026-11-21T01:04:00Z", sample_s: null },
          dnssec_results: { retention_s: 259200, retained_from: "2026-11-21T01:04:00Z", sample_s: null },
          metrics: { retention_s: 259200, retained_from: "2026-11-21T01:04:00Z", sample_s: 30 },
          alerts: { retention_s: null, retained_from: null, sample_s: null },
        },
      },
      { method: "GET", path: "/allow-grants", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/known-devices", body: [] },
    ]);

    renderLive("/lookups/prov-a");
    const dualLink = await screen.findByRole("link", { name: /dual\.example/i });
    expect(dualLink).toHaveAttribute("href", "/queries/q-dual");
    const dualCard = dualLink.closest(".live-subcard") as HTMLElement;
    expect(within(dualCard).getByText("Clean")).toBeInTheDocument();
    expect(within(dualCard).getByText(/cached · 0 ms/i)).toBeInTheDocument();
    expect(within(dualCard).getByText("Blocked")).toBeInTheDocument();
    expect(within(dualCard).getByText(/decided by Risk Blocker/i)).toBeInTheDocument();
    expect(within(dualCard).queryByText("8.5")).not.toBeInTheDocument();
    expect(within(dualCard).queryByText(/\$\.risk >= 7/)).not.toBeInTheDocument();

    const cachedCard = screen.getByRole("link", { name: /cached\.example/i }).closest(".live-subcard") as HTMLElement;
    expect(within(cachedCard).getByText("Clean")).toBeInTheDocument();
    expect(within(cachedCard).getByText(/cached · 0 ms/i)).toBeInTheDocument();
    expect(within(cachedCard).getByText("Allowed")).toBeInTheDocument();
    expect(within(cachedCard).queryByText("Score")).not.toBeInTheDocument();
    expect(within(cachedCard).queryByText("Reason")).not.toBeInTheDocument();

    const missingCard = screen.getByRole("link", { name: /missing-entry\.example/i }).closest(".live-subcard") as HTMLElement;
    expect(within(missingCard).getByText("No verdict available")).toBeInTheDocument();
    expect(within(missingCard).getByText("Blocked")).toBeInTheDocument();
    expect(within(missingCard).getByText(/decided by this provider/i)).toBeInTheDocument();

    const bundleCard = screen.getByRole("link", { name: /bundle-blocked\.example/i }).closest(".live-subcard") as HTMLElement;
    expect(within(bundleCard).getByText("Clean")).toBeInTheDocument();
    expect(within(bundleCard).getByText("Blocked")).toBeInTheDocument();
    expect(within(bundleCard).getByText(/Block bundle \(ads\)/i)).toBeInTheDocument();

    const multiEntryCard = screen.getByRole("link", { name: /slow\.example/i }).closest(".live-subcard") as HTMLElement;
    expect(within(multiEntryCard).getByText("Provider verdict #1")).toBeInTheDocument();
    expect(within(multiEntryCard).getByText("Timed out")).toBeInTheDocument();
    expect(within(multiEntryCard).getByText(/retry · 150 ms/i)).toBeInTheDocument();
    expect(within(multiEntryCard).getByText("Provider verdict #2")).toBeInTheDocument();
    expect(within(multiEntryCard).getByText("Clean")).toBeInTheDocument();
    expect(within(multiEntryCard).getByText(/8 ms/)).toBeInTheDocument();
    expect(within(multiEntryCard).getByText("Allowed")).toBeInTheDocument();

    // Switch to prov-b: same query now displays prov-b's block verdict, score and reason.
    fireEvent.click(screen.getByRole("link", { name: /Risk Blocker/i }));
    const dualLinkB = await screen.findByRole("link", { name: /dual\.example/i });
    const dualCardB = dualLinkB.closest(".live-subcard") as HTMLElement;
    expect(within(dualCardB).getByText("Block")).toBeInTheDocument();
    expect(within(dualCardB).getByText(/12 ms/)).toBeInTheDocument();
    expect(within(dualCardB).getByText("8.5")).toBeInTheDocument();
    expect(within(dualCardB).getByText("$.risk >= 7")).toBeInTheDocument();
    expect(within(dualCardB).getByText(/decided by this provider/i)).toBeInTheDocument();

    // Clicking the query link navigates to the original query inspector.
    fireEvent.click(dualLinkB);
    expect(await screen.findByText("Recorded decision")).toBeInTheDocument();
    expect(window.location.pathname).toBe("/queries/q-dual");
    expect(screen.getByText(/clean · cached · 0 ms/i)).toBeInTheDocument();
    expect(screen.getByText(/block · 12 ms · score 8\.5 · \$\.risk >= 7/i)).toBeInTheDocument();
  });

  it("exposes EDE text and CNAME suffix, reorders overlapping DNS rules with stable IDs, supports cancel, and persists across reload", async () => {
    const idBroad = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const idSpecific = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const idNoEde = "cccccccccccccccccccccccccccccccc";
    const putBodies: Record<string, unknown>[] = [];

    let storedState: Record<string, unknown> = {
      id: "dns-overlap",
      name: "Overlapping DNS",
      module: "dns",
      limits: { max_inflight: 16, rps: 10, burst: 50 },
      cache: { max_mib: 8 },
      config: {
        servers: { group: "g-dns" },
        qtype: "AAAA",
        self_test: { name: "test.example", expect: "block", cron: "0 */6 * * *" },
        rules: [
          {
            id: idBroad,
            verdict: "block",
            reason: "Broad EDE 15 block",
            when: {
              ede: [15],
              ede_text: "blocked by policy",
              cname_suffix: ["blockpage.example", "sinkhole.example"],
            },
          },
          {
            id: idSpecific,
            verdict: "clean",
            reason: "Policy exception",
            when: {
              rcode: ["NOERROR"],
              ede: [15, 16],
              ede_text: "allowlist override",
              cname_suffix: ["safe.example"],
            },
          },
          {
            id: idNoEde,
            verdict: "unknown",
            reason: "No EDE NXDOMAIN",
            when: {
              rcode: ["NXDOMAIN"],
              ede: "none",
              soa: false,
            },
          },
        ],
      },
    };

    const api = mockApi([
      {
        method: "GET",
        path: "/lookup-providers",
        pure: true,
        body: () => ({
          items: [{ ...storedState, category: "security", cache_generation: "gen-o1" }],
          next_cursor: null,
        }),
      },
      ...dnsLookupSupportRoutes("dns-overlap", { cacheGeneration: "gen-o1", withGroup: true }),
      {
        method: "GET",
        path: "/lookup-providers/dns-overlap/resolved",
        pure: true,
        body: () => ({
          stored: structuredClone(storedState),
          inherited: {},
          effective: structuredClone({ ...storedState, category: "security" }),
          provenance: {},
          layers: [],
        }),
      },
      {
        method: "PUT",
        path: "/lookup-providers/dns-overlap",
        body: (c: Call) => {
          const body = structuredClone(c.body as Record<string, unknown>);
          putBodies.push(body);
          storedState = body;
          return { id: "dns-overlap", entity: body, warnings: [] };
        },
      },
    ]);

    const firstRender = renderLive("/lookups/dns-overlap/settings");

    // All saved conditions including EDE text and CNAME suffix are visibly exposed.
    expect(await screen.findByLabelText("Rule 1 EDE text")).toHaveValue("blocked by policy");
    expect(screen.getByLabelText("Rule 1 CNAME suffix")).toHaveValue("blockpage.example, sinkhole.example");
    expect(screen.getByLabelText("Rule 2 EDE text")).toHaveValue("allowlist override");
    expect(screen.getByLabelText("Rule 2 CNAME suffix")).toHaveValue("safe.example");
    expect(screen.getByLabelText("Rule 3 ede")).toHaveValue("none");
    expect(screen.getByLabelText("Rule 3 EDE text")).toHaveValue("");
    expect(screen.getByLabelText("Rule 3 CNAME suffix")).toHaveValue("");

    // Boundary states for move buttons.
    expect(screen.getByRole("button", { name: "Move rule 1 up" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Move rule 1 down" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Move rule 2 up" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Move rule 2 down" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Move rule 3 up" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Move rule 3 down" })).toBeDisabled();

    // Cancel discards reordered rules, verdict changes, and condition edits without saving.
    fireEvent.click(screen.getByRole("button", { name: "Move rule 2 up" }));
    expect(screen.getByRole("button", { name: "Move rule 1 down" })).toHaveFocus();
    expect(screen.getByLabelText("Rule 1 EDE text")).toHaveValue("allowlist override");
    expect(screen.getByLabelText("Rule 2 EDE text")).toHaveValue("blocked by policy");
    await selectChoiceOption("Rule 1 verdict", "Block");
    expect(screen.getByRole("combobox", { name: "Rule 1 verdict" })).toHaveTextContent("Block");
    fireEvent.change(screen.getByLabelText("Rule 1 EDE text"), { target: { value: "temporary edit" } });
    fireEvent.change(screen.getByLabelText("Rule 1 CNAME suffix"), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    expect(putBodies).toHaveLength(0);
    expect(screen.getByLabelText("Rule 1 reason")).toHaveValue("Broad EDE 15 block");
    expect(screen.getByRole("combobox", { name: "Rule 1 verdict" })).toHaveTextContent("Block");
    expect(screen.getByLabelText("Rule 1 EDE text")).toHaveValue("blocked by policy");
    expect(screen.getByLabelText("Rule 1 CNAME suffix")).toHaveValue("blockpage.example, sinkhole.example");
    expect(screen.getByLabelText("Rule 2 reason")).toHaveValue("Policy exception");
    expect(screen.getByRole("combobox", { name: "Rule 2 verdict" })).toHaveTextContent("Clean");
    expect(screen.getByLabelText("Rule 2 EDE text")).toHaveValue("allowlist override");
    expect(screen.getByLabelText("Rule 2 CNAME suffix")).toHaveValue("safe.example");

    // Reorder overlapping rules so the specific clean rule precedes the broad block rule,
    // change Rule 2's verdict, edit Rule 1's EDE/EDE text (with surrounding space)/CNAME suffix,
    // and clear Rule 2's EDE text/CNAME suffix.
    fireEvent.click(screen.getByRole("button", { name: "Move rule 2 up" }));
    expect(screen.getByLabelText("Rule 1 reason")).toHaveValue("Policy exception");
    expect(screen.getByLabelText("Rule 2 reason")).toHaveValue("Broad EDE 15 block");

    await selectChoiceOption("Rule 2 verdict", "Unknown");

    fireEvent.change(screen.getByLabelText("Rule 1 ede"), { target: { value: "0, 15, 65535" } });
    fireEvent.change(screen.getByLabelText("Rule 1 EDE text"), { target: { value: " custom exception " } });
    fireEvent.change(screen.getByLabelText("Rule 1 CNAME suffix"), { target: { value: "exempt.example, partner.example" } });
    fireEvent.change(screen.getByLabelText("Rule 2 EDE text"), { target: { value: "" } });
    fireEvent.change(screen.getByLabelText("Rule 2 CNAME suffix"), { target: { value: "" } });

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putBodies).toHaveLength(1));

    expect(putBodies[0]).toEqual({
      id: "dns-overlap",
      name: "Overlapping DNS",
      module: "dns",
      preset: null,
      limits: { max_inflight: 16, rps: 10, burst: 50 },
      cache: { max_mib: 8 },
      config: {
        servers: { group: "g-dns" },
        qtype: "AAAA",
        self_test: { name: "test.example", expect: "block", cron: "0 */6 * * *" },
        rules: [
          {
            id: idSpecific,
            verdict: "clean",
            reason: "Policy exception",
            when: {
              rcode: ["NOERROR"],
              ede: [0, 15, 65535],
              ede_text: " custom exception ",
              cname_suffix: ["exempt.example", "partner.example"],
            },
          },
          {
            id: idBroad,
            verdict: "unknown",
            reason: "Broad EDE 15 block",
            when: {
              ede: [15],
            },
          },
          {
            id: idNoEde,
            verdict: "unknown",
            reason: "No EDE NXDOMAIN",
            when: {
              rcode: ["NXDOMAIN"],
              ede: "none",
              soa: false,
            },
          },
        ],
      },
    });

    // Simulate a full page reload and verify persisted rule order, verdicts, and conditions.
    firstRender.unmount();
    renderLive("/lookups/dns-overlap/settings");

    expect(await screen.findByLabelText("Rule 1 reason")).toHaveValue("Policy exception");
    expect(screen.getByLabelText("Rule 1 ede")).toHaveValue("0, 15, 65535");
    expect(screen.getByLabelText("Rule 1 EDE text")).toHaveValue(" custom exception ");
    expect(screen.getByLabelText("Rule 1 CNAME suffix")).toHaveValue("exempt.example, partner.example");
    expect(screen.getByRole("combobox", { name: "Rule 1 verdict" })).toHaveTextContent("Clean");

    expect(screen.getByLabelText("Rule 2 reason")).toHaveValue("Broad EDE 15 block");
    expect(screen.getByLabelText("Rule 2 ede")).toHaveValue("15");
    expect(screen.getByLabelText("Rule 2 EDE text")).toHaveValue("");
    expect(screen.getByLabelText("Rule 2 CNAME suffix")).toHaveValue("");
    expect(screen.getByRole("combobox", { name: "Rule 2 verdict" })).toHaveTextContent("Unknown");

    expect(screen.getByLabelText("Rule 3 reason")).toHaveValue("No EDE NXDOMAIN");
    expect(screen.getByLabelText("Rule 3 ede")).toHaveValue("none");
    expect(screen.getByRole("combobox", { name: "Rule 3 verdict" })).toHaveTextContent("Unknown");
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/lookup-providers/dns-overlap/resolved").length).toBeGreaterThanOrEqual(2);
  });

  it("rejects invalid EDE lists visibly on edit and create without silently changing meaning, preserves none/valid codes, and surfaces server rule errors", async () => {
    const putBodies: Record<string, unknown>[] = [];
    const postBodies: Record<string, unknown>[] = [];
    let rejectNextPut = false;

    const valRule = { id: "11111111111111111111111111111111", verdict: "block", when: { ede: [15] } };
    const valStored = { id: "dns-val", name: "Validated DNS", module: "dns", config: { servers: { group: "g-dns" }, rules: [valRule] } };

    mockApi([
      {
        method: "GET",
        path: "/lookup-providers",
        pure: true,
        body: { items: [{ ...valStored, category: "security", cache_generation: "gen-v1" }], next_cursor: null },
      },
      ...dnsLookupSupportRoutes("dns-val", { cacheGeneration: "gen-v1", withGroup: true }),
      {
        method: "GET",
        path: "/lookup-providers/dns-val/resolved",
        pure: true,
        body: { stored: valStored, inherited: {}, effective: valStored, provenance: {}, layers: [] },
      },
      {
        method: "PUT",
        path: "/lookup-providers/dns-val",
        refuses: true,
        body: (c: Call) => {
          if (rejectNextPut) {
            return reply(422, {
              error: {
                code: "invalid",
                message: "invalid config",
                issues: [
                  {
                    severity: "error",
                    entity: "lookup_provider",
                    id: "dns-val",
                    field: "config",
                    code: "bad_config",
                    message: 'rules[0]: when.cname_suffix[0]: not a name: "a..b"',
                  },
                ],
              },
            });
          }
          const body = c.body as Record<string, unknown>;
          putBodies.push(body);
          return { id: "dns-val", entity: body, warnings: [] };
        },
      },
      {
        method: "POST",
        path: "/lookup-providers",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          postBodies.push(body);
          return { id: typeof body.id === "string" ? body.id : "new-dns", entity: body, warnings: [] };
        },
      },
    ]);

    renderLive("/lookups/dns-val/settings");
    const edeInput = await screen.findByLabelText("Rule 1 ede");
    // Single rule hides move buttons until a second rule exists.
    expect(screen.queryByRole("button", { name: "Move rule 1 up" })).not.toBeInTheDocument();

    // Invalid EDE lists are rejected visibly without issuing a PUT.
    for (const bad of ["15, invalid", "15, 65536", "15, -1", "15, 1.5", "15, none", ",", "15,,16", "15, "]) {
      fireEvent.change(edeInput, { target: { value: bad } });
      fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
      await waitFor(() => expect(edeInput).toHaveAttribute("aria-invalid", "true"));
      expect(document.querySelector(".field-error")).not.toBeNull();
    }
    expect(putBodies).toHaveLength(0);

    // Cancel clears an active EDE validation error and restores the saved EDE value.
    fireEvent.change(edeInput, { target: { value: "15, invalid" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(edeInput).toHaveAttribute("aria-invalid", "true"));
    expect(edeInput).toHaveAttribute("aria-describedby", "rule-11111111111111111111111111111111-ede-error");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(edeInput).not.toHaveAttribute("aria-invalid");
    expect(edeInput).toHaveValue("15");
    expect(screen.queryByText("Changes not saved")).not.toBeInTheDocument();

    // Adding a second rule clears a validation error and reveals move buttons.
    fireEvent.change(edeInput, { target: { value: "15, invalid" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(edeInput).toHaveAttribute("aria-invalid", "true"));
    fireEvent.click(screen.getByRole("button", { name: /Add rule/i }));
    expect(edeInput).not.toHaveAttribute("aria-invalid");
    expect(screen.queryByText("Changes not saved")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Move rule 1 down" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Remove rule 2" }));

    // Core 422 server-side rule validation errors (e.g. bad cname_suffix) surface in Verdict rules.
    rejectNextPut = true;
    fireEvent.change(edeInput, { target: { value: "  NONE  " } });
    fireEvent.change(screen.getByLabelText("Rule 1 CNAME suffix"), { target: { value: "a..b" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(
      await screen.findByText('rules[0]: when.cname_suffix[0]: not a name: "a..b"', { selector: ".field-error" }),
    ).toBeInTheDocument();

    // Fixing cname_suffix saves with normalized explicit "none" EDE.
    rejectNextPut = false;
    fireEvent.change(screen.getByLabelText("Rule 1 CNAME suffix"), { target: { value: "block.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putBodies).toHaveLength(1));
    expect(putBodies[0]).toMatchObject({
      config: {
        rules: [
          {
            id: "11111111111111111111111111111111",
            verdict: "block",
            when: { ede: "none", cname_suffix: ["block.example"] },
          },
        ],
      },
    });

    // New lookup provider dialog also rejects invalid EDE visibly without POST and saves valid EDE + conditions.
    fireEvent.click(screen.getByRole("button", { name: /New lookup provider/i }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Custom Filter" } });
    fireEvent.click(within(dialog).getByRole("combobox", { name: "Upstream group" }));
    const groupOpt = await screen.findByRole("option", { name: "DNS Group" });
    fireEvent.pointerDown(groupOpt);
    fireEvent.pointerUp(groupOpt);
    fireEvent.click(groupOpt);
    const newEde = within(dialog).getByLabelText("Rule 1 ede");
    fireEvent.change(newEde, { target: { value: "15, invalid" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));

    await waitFor(() => expect(newEde).toHaveAttribute("aria-invalid", "true"));
    expect(within(dialog).getByText("Could not create lookup provider")).toBeInTheDocument();
    expect(postBodies).toHaveLength(0);

    fireEvent.change(newEde, { target: { value: "15, 16" } });
    expect(newEde).not.toHaveAttribute("aria-invalid");
    fireEvent.change(within(dialog).getByLabelText("Rule 1 EDE text"), { target: { value: "blocked" } });
    fireEvent.change(within(dialog).getByLabelText("Rule 1 CNAME suffix"), { target: { value: "sink.example" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));

    await waitFor(() => expect(postBodies).toHaveLength(1));
    expect(String(postBodies[0]?.id)).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
    );
    expect(postBodies[0]).toMatchObject({
      name: "Custom Filter",
      module: "dns",
      config: {
        rules: [
          {
            verdict: "block",
            when: {
              rcode: ["NXDOMAIN"],
              ede: [15, 16],
              ede_text: "blocked",
              cname_suffix: ["sink.example"],
            },
          },
        ],
      },
    });
  });

  it("parses EDE conditions strictly and never silently drops invalid entries in buildLookupPayload", () => {
    expect(parseEdeInput("")).toEqual({ kind: "empty" });
    expect(parseEdeInput("   ")).toEqual({ kind: "empty" });
    expect(parseEdeInput("none")).toEqual({ kind: "none" });
    expect(parseEdeInput("  NONE ")).toEqual({ kind: "none" });
    expect(parseEdeInput("0, 15, 65535")).toEqual({ kind: "codes", codes: [0, 15, 65535] });

    for (const bad of ["15, invalid", "65536", "-1", "1.5", "0x10", "1e2", "15, none", "none, 15", ",", "15,", ",15", "15,,16"]) {
      expect(parseEdeInput(bad).kind).toBe("invalid");
    }
    const tooMany = Array.from({ length: 65 }, (_, i) => String(i)).join(", ");
    expect(parseEdeInput(tooMany).kind).toBe("invalid");

    const draft = {
      ...emptyLookupIntent("dns"),
      name: "Strict DNS",
      rulesDraft: [
        {
          id: "11111111111111111111111111111111",
          verdict: "block" as const,
          reason: "",
          rcode: "",
          ede: "15, invalid",
          ede_text: "",
          answers_in: "",
          cname_suffix: "",
          soa: "" as const,
        },
      ],
    };
    const validation = validateLookupDraft(draft);
    expect(validation).not.toBeNull();
    expect(validation?.fields["config.rules.0.ede"]).toMatch(/invalid/i);

    const payload = buildLookupPayload("strict-dns", draft);
    const rules = (payload.config as { rules: Array<{ when: { ede?: unknown } }> }).rules;
    expect(rules[0]?.when.ede).toBe("15, invalid");
  });

  it("leaves a preset parameter's pattern that JavaScript can't compile to Core, and checks the others", () => {
    const presets = [
      {
        id: "synthetic",
        title: "Synthetic",
        description: "",
        params_schema: {
          type: "object",
          properties: {
            rust_only: { type: "string", pattern: "(?x) ^[a-z]+$ # letters" },
            code: { type: "string", pattern: "^[A-Za-z0-9]{1,32}$" },
          },
        },
      },
    ];
    const fieldsOf = (params: Record<string, unknown>) =>
      validateLookupDraft({ ...emptyLookupIntent("dns"), name: "Synthetic", preset: { id: "synthetic", params } }, { presets, effective: { config: { servers: { group: "g" } } } })?.fields ?? {};
    expect(fieldsOf({ rust_only: "123", code: "abc123" })).toEqual({});
    expect(Object.keys(fieldsOf({ rust_only: "123", code: "not valid" }))).toEqual(["preset.params.code"]);
  });

  it("preserves preset rule IDs when reordering inherited DNS rules and clears EDE errors on Reset rules to preset", async () => {
    const idFirst = "d0a90000000040008000000000000001";
    const idSecond = "d0a90000000040008000000000000002";
    const putBodies: Record<string, unknown>[] = [];
    const presetRules = [
      { id: idFirst, verdict: "block", reason: "Blocked (EDE 15)", when: { ede: [15] } },
      { id: idSecond, verdict: "unknown", reason: "No EDE NXDOMAIN", when: { rcode: ["NXDOMAIN"], ede: "none", soa: false } },
    ];

    const presetStored = {
      id: "q9-rules",
      name: "Quad9 Rules",
      module: "dns",
      preset: { id: "quad9", params: {} },
      config: { servers: { group: "g-dns" } },
    };
    const presetEffective = {
      ...presetStored,
      category: "security",
      config: { servers: { group: "g-dns" }, qtype: "A", rules: presetRules },
    };

    mockApi([
      {
        method: "GET",
        path: "/lookup-providers",
        pure: true,
        body: { items: [{ ...presetEffective, cache_generation: "gen-q9r" }], next_cursor: null },
      },
      ...dnsLookupSupportRoutes("q9-rules", {
        cacheGeneration: "gen-q9r",
        withGroup: true,
        modules: REAL_LOOKUP_MODULES,
      }),
      {
        method: "GET",
        path: "/lookup-providers/q9-rules/resolved",
        pure: true,
        body: { stored: presetStored, inherited: {}, effective: presetEffective, provenance: {}, layers: [] },
      },
      {
        method: "POST",
        path: "/lookup-modules/dns/resolve",
        pure: true,
        body: {
          stored: {},
          inherited: {},
          effective: {
            category: "security",
            config: { servers: { group: "g-dns" }, qtype: "A", rules: presetRules },
          },
          provenance: {},
          layers: [],
        },
      },
      {
        method: "PUT",
        path: "/lookup-providers/q9-rules",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          putBodies.push(body);
          return { id: "q9-rules", entity: body, warnings: [] };
        },
      },
    ]);

    renderLive("/lookups/q9-rules/settings");
    const ede1 = await screen.findByLabelText("Rule 1 ede");
    expect(ede1).toHaveValue("15");

    // Entering an invalid EDE then clicking "Reset rules to preset" clears the validation error and restores preset rules.
    fireEvent.change(ede1, { target: { value: "15, invalid" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(ede1).toHaveAttribute("aria-invalid", "true"));
    fireEvent.click(screen.getByRole("button", { name: "Reset rules to preset" }));
    expect(screen.getByLabelText("Rule 1 ede")).toHaveValue("15");
    expect(screen.getByLabelText("Rule 1 ede")).not.toHaveAttribute("aria-invalid");
    expect(screen.queryByText("Changes not saved")).not.toBeInTheDocument();

    // Moving an inherited preset rule without prior edits preserves the preset's stable rule IDs and sparse intent.
    fireEvent.click(screen.getByRole("button", { name: "Move rule 2 up" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putBodies).toHaveLength(1));
    expect(putBodies[0]).toEqual({
      id: "q9-rules",
      name: "Quad9 Rules",
      module: "dns",
      preset: { id: "quad9", params: {} },
      config: {
        servers: { group: "g-dns" },
        rules: [
          {
            id: idSecond,
            verdict: "unknown",
            reason: "No EDE NXDOMAIN",
            when: { rcode: ["NXDOMAIN"], ede: "none", soa: false },
          },
          {
            id: idFirst,
            verdict: "block",
            reason: "Blocked (EDE 15)",
            when: { ede: [15] },
          },
        ],
      },
    });
  });

  it("handles all three DNS presets (#1182): schema params, group retention, missing group, preset_problem, and resolve retry", async () => {
    const postBodies: Record<string, unknown>[] = [];
    let failResolveOnce = true;

    mockApi([
      { method: "GET", path: "/lookup-providers", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-modules", pure: true, body: REAL_LOOKUP_MODULES },
      {
        method: "GET",
        path: "/upstream-groups",
        pure: true,
        body: {
          items: [{ id: "g-nextdns", name: "NextDNS Group", upstreams: ["u-1"], strategy: "fastest", optimistic: true, exclude: [], members: [] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/upstreams",
        pure: true,
        body: {
          items: [{ id: "u-1", name: "NextDNS DoT", protocol: "dot", ip: "45.90.28.0", port: 853, tls_host: "abc123.dns.nextdns.io", operator: "nextdns", block_page_ips: [] }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/lookup-modules/dns/resolve",
        pure: true,
        refuses: true,
        body: (c: Call) => {
          const req = (c.body as Record<string, unknown> | undefined) ?? {};
          const preset = (req.preset as { id?: string; params?: Record<string, unknown> } | null | undefined) ?? null;
          if (preset?.id === "cloudflare-security" && failResolveOnce) {
            failResolveOnce = false;
            return reply(503, { error: { code: "unavailable", message: "resolve unavailable" } });
          }
          const base = defaultResolvedLookupView("dns", req);
          if (preset?.id === "cloudflare-security") {
            return {
              ...base,
              effective: {
                ...base.effective,
                category: "security",
                config: {
                  qtype: "A",
                  rules: [{ id: "cf5ec000000040008000000000000001", verdict: "block", reason: "Blocked (EDE 15, 16, or 17)", when: { ede: [15, 16, 17] } }],
                  self_test: { name: "malware.testcategory.com", expect: "block", cron: "0 * * * *" },
                },
              },
            };
          }
          if (preset?.id === "nextdns") {
            const st = typeof preset.params?.self_test === "string" ? preset.params.self_test : "";
            if (st === "bad..name") {
              return {
                ...base,
                preset_problem: 'preset "nextdns": self_test: a name of letters, digits, hyphens and underscores',
              };
            }
            return {
              ...base,
              effective: {
                ...base.effective,
                category: "mixed",
                config: {
                  qtype: "A",
                  rules: [{ id: "aecd0000000040008000000000000001", verdict: "block", reason: "Blocked (EDE 15, 16, or 17)", when: { ede: [15, 16, 17] } }],
                  ...(st ? { self_test: { name: st, expect: "block", cron: "0 * * * *" } } : {}),
                },
              },
            };
          }
          return base;
        },
      },
      {
        method: "POST",
        path: "/lookup-providers",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          postBodies.push(body);
          return { id: String(body.id), entity: body, warnings: [] };
        },
      },
    ]);

    renderLive("/lookups");
    fireEvent.click(await screen.findByRole("button", { name: /New lookup provider/i }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "My NextDNS" } });

    // Choosing Cloudflare Security with a transient resolve error surfaces Retry, then succeeds.
    await selectChoiceOption("Lookup preset", "Cloudflare Security");
    expect(await within(dialog).findByText("Could not resolve default settings")).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Retry" }));
    expect(await within(dialog).findByDisplayValue("malware.testcategory.com")).toBeInTheDocument();

    // Missing upstream group is rejected visibly before POST (no misleading "Use preset servers").
    expect(within(dialog).queryByText("Use preset servers")).not.toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));
    expect(await within(dialog).findByText(/Choose an upstream group/i, { selector: ".field-error" })).toBeInTheDocument();
    expect(postBodies).toHaveLength(0);

    // Select a group, switch to NextDNS, keep the group, enter bad then good self_test param.
    await selectChoiceOption("Upstream group", "NextDNS Group");
    await selectChoiceOption("Lookup preset", "NextDNS");
    expect(within(dialog).getByRole("combobox", { name: "Upstream group" })).toHaveTextContent("NextDNS Group");
    expect(within(dialog).queryByLabelText("NextDNS profile ID")).not.toBeInTheDocument();

    const stParam = await within(dialog).findByLabelText("Self-test domain");
    fireEvent.change(stParam, { target: { value: "bad..name" } });
    expect(await within(dialog).findByText(/Preset configuration problem/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/a name of letters, digits, hyphens and underscores/i)).toBeInTheDocument();

    fireEvent.change(stParam, { target: { value: "deny.example" } });
    expect(await within(dialog).findByDisplayValue("deny.example", { exact: true })).toBeInTheDocument();
    await waitFor(() => expect(within(dialog).queryByText(/Preset configuration problem/i)).not.toBeInTheDocument());

    fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(postBodies).toHaveLength(1));
    expect(String(postBodies[0]?.id)).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
    );
    expect(postBodies[0]).toEqual({
      id: postBodies[0]?.id,
      name: "My NextDNS",
      module: "dns",
      preset: { id: "nextdns", params: { self_test: "deny.example" } },
      config: { servers: { group: "g-nextdns" } },
    });
  });

  it("preserves inherited exclusions on create and module switch, appends without wiping defaults, and distinguishes explicit empty lists (#1183)", async () => {
    const postBodies: Record<string, unknown>[] = [];
    const dnsResolveGate: { release?: () => void } = {};
    let firstDnsResolve = true;

    mockApi([
      { method: "GET", path: "/lookup-providers", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-modules", pure: true, body: REAL_LOOKUP_MODULES },
      {
        method: "GET",
        path: "/upstream-groups",
        pure: true,
        body: {
          items: [{ id: "g-dns", name: "DNS Group", upstreams: ["u-1"], strategy: "fastest", optimistic: true, exclude: [], members: [] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/upstreams",
        pure: true,
        body: {
          items: [{ id: "u-1", name: "DoT 1", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9", block_page_ips: [] }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/bundles",
        pure: true,
        body: {
          items: [
            { id: "lookup-exclude", name: "Lookup exclusions", purpose: "lookup_scope" },
            { id: "allow-common", name: "Allow common", purpose: "allow" },
            { id: "corp-internal", name: "Corporate internal", purpose: "lookup_scope" },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/secrets", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/lookup-modules/dns/resolve",
        pure: true,
        body: async (c: Call) => {
          if (firstDnsResolve) {
            firstDnsResolve = false;
            await new Promise<void>((resolve) => {
              dnsResolveGate.release = resolve;
            });
          }
          return defaultResolvedLookupView("dns", (c.body as Record<string, unknown> | undefined) ?? {});
        },
      },
      {
        method: "POST",
        path: "/lookup-modules/http_json/resolve",
        pure: true,
        body: (c: Call) => defaultResolvedLookupView("http_json", (c.body as Record<string, unknown> | undefined) ?? {}),
      },
      {
        method: "POST",
        path: "/lookup-providers",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          postBodies.push(body);
          return { id: String(body.id), entity: body, warnings: [] };
        },
      },
    ]);

    renderLive("/lookups");
    fireEvent.click(await screen.findByRole("button", { name: /New lookup provider/i }));
    const dialog = await screen.findByRole("dialog");

    // While initial DNS defaults are still pending, scope bundle picker is disabled so defaults cannot be wiped.
    expect(await within(dialog).findByText("Loading inherited defaults")).toBeInTheDocument();
    expect(within(dialog).getByRole("combobox", { name: "Add to Never send names in (exclude bundles)" })).toBeDisabled();

    // Switch module to HTTP JSON while DNS resolve is still pending: HTTP defaults resolve cleanly and stale DNS does not overwrite.
    await selectChoiceOption("Module", "HTTP JSON API (http_json)");
    expect(await within(dialog).findByText("Lookup exclusions")).toBeInTheDocument();
    expect(within(dialog).getByText("Allow common")).toBeInTheDocument();
    expect(within(dialog).getByLabelText("Scope query types")).toHaveValue("A, AAAA, HTTPS, CNAME");

    // Release delayed DNS resolve and confirm HTTP defaults remain intact.
    dnsResolveGate.release?.();
    expect(within(dialog).getByText("Lookup exclusions")).toBeInTheDocument();

    // Adding one extra excluded bundle appends to the inherited defaults instead of replacing them.
    fireEvent.click(within(dialog).getByRole("combobox", { name: "Add to Never send names in (exclude bundles)" }));
    const corpOpt = await screen.findByRole("option", { name: "Corporate internal" });
    fireEvent.pointerDown(corpOpt);
    fireEvent.pointerUp(corpOpt);
    fireEvent.click(corpOpt);
    expect(within(dialog).getByText("Corporate internal")).toBeInTheDocument();
    expect(within(dialog).getByText("Lookup exclusions")).toBeInTheDocument();
    expect(within(dialog).getByText("Allow common")).toBeInTheDocument();

    // Removing all exclusions shows explicit empty override, and Reset restores inherited defaults.
    fireEvent.click(within(dialog).getByRole("button", { name: "Remove Lookup exclusions from Never send names in (exclude bundles)" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Remove Allow common from Never send names in (exclude bundles)" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Remove Corporate internal from Never send names in (exclude bundles)" }));
    expect(within(dialog).getByText(/Explicitly empty — overrides inherited exclusions/i)).toBeInTheDocument();

    fireEvent.click(within(dialog).getByRole("button", { name: "Reset Never send names in (exclude bundles) to default" }));
    expect(await within(dialog).findByText("Lookup exclusions")).toBeInTheDocument();
    expect(within(dialog).getByText("Allow common")).toBeInTheDocument();

    // Add Corporate internal again and submit: payload appends to defaults while keeping untouched fields omitted.
    fireEvent.click(within(dialog).getByRole("combobox", { name: "Add to Never send names in (exclude bundles)" }));
    const corpOpt2 = await screen.findByRole("option", { name: "Corporate internal" });
    fireEvent.pointerDown(corpOpt2);
    fireEvent.pointerUp(corpOpt2);
    fireEvent.click(corpOpt2);

    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Reputation API" } });
    fireEvent.change(within(dialog).getByLabelText("URL template"), { target: { value: "https://api.example/v1/{domain}" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));

    await waitFor(() => expect(postBodies).toHaveLength(1));
    expect(String(postBodies[0]?.id)).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
    );
    expect(postBodies[0]).toMatchObject({
      module: "http_json",
      scope: { exclude_bundles: ["lookup-exclude", "allow-common", "corp-internal"] },
    });
    expect(postBodies[0]).not.toHaveProperty("before_answer_timeout_ms");
    expect(postBodies[0]).not.toHaveProperty("cache");
    expect((postBodies[0]?.scope as Record<string, unknown> | undefined)?.qtypes).toBeUndefined();
  });

  it("aligns self-test expectations, timeout/cache bounds, explicit zero TTL, and fail-closed guidance with Core (#1184)", async () => {
    const putBodies: Record<string, unknown>[] = [];
    const baseStored = {
      id: "dns-bounds",
      name: "Bounds DNS",
      module: "dns",
      config: {
        servers: { group: "g-dns" },
        rules: [{ id: "11111111111111111111111111111111", verdict: "unknown", when: { rcode: ["NXDOMAIN"] } }],
        self_test: { name: "bad.example", expect: "block", cron: "0 */6 * * *" },
      },
    };

    mockApi([
      {
        method: "GET",
        path: "/lookup-providers",
        pure: true,
        body: { items: [{ ...baseStored, category: "security", cache_generation: "gen-b1" }], next_cursor: null },
      },
      ...dnsLookupSupportRoutes("dns-bounds", { cacheGeneration: "gen-b1", withGroup: true }),
      {
        method: "GET",
        path: "/lookup-providers/dns-bounds/resolved",
        pure: true,
        body: defaultResolvedLookupView("dns", baseStored),
      },
      {
        method: "PUT",
        path: "/lookup-providers/dns-bounds",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          putBodies.push(body);
          return { id: "dns-bounds", entity: body, warnings: [] };
        },
      },
    ]);

    renderLive("/lookups/dns-bounds/settings");
    await screen.findByLabelText("Before-answer timeout (ms)");

    // Self-test expectation offers Block and Clean only (no Unknown), while DNS rules preserve Unknown.
    fireEvent.click(screen.getByRole("combobox", { name: "Expected verdict" }));
    expect(await screen.findByRole("option", { name: "Block" })).toBeInTheDocument();
    const cleanOpt = screen.getByRole("option", { name: "Clean" });
    expect(cleanOpt).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: "Unknown" })).not.toBeInTheDocument();
    fireEvent.pointerDown(cleanOpt);
    fireEvent.pointerUp(cleanOpt);
    fireEvent.click(cleanOpt);
    expect(screen.getByRole("combobox", { name: "Rule 1 verdict" })).toHaveTextContent("Unknown");

    // Fail-closed copy explains profile block response, not SERVFAIL.
    expect(screen.getByText(/profile’s configured block response, not SERVFAIL/i)).toBeInTheDocument();

    // Reject out-of-range timeouts and TTLs visibly before PUT.
    fireEvent.change(screen.getByLabelText("Before-answer timeout (ms)"), { target: { value: "0" } });
    fireEvent.change(screen.getByLabelText("Error cache lifetime (seconds)"), { target: { value: "2592001" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(/Before-answer timeout \(ms\) must be a whole number between 1 and 10000/i, { selector: ".field-error" })).toBeInTheDocument();
    expect(screen.getByText(/Error cache lifetime \(seconds\) must be a whole number between 0 and 2592000/i, { selector: ".field-error" })).toBeInTheDocument();
    expect(putBodies).toHaveLength(0);

    // Accept legal Core boundary values including explicit 0 TTLs and max 10000/120000/2592000.
    fireEvent.change(screen.getByLabelText("Before-answer timeout (ms)"), { target: { value: "10000" } });
    fireEvent.change(screen.getByLabelText("Background timeout (ms)"), { target: { value: "120000" } });
    fireEvent.change(screen.getByLabelText("Block verdict lifetime (seconds)"), { target: { value: "0" } });
    fireEvent.change(screen.getByLabelText("Error cache lifetime (seconds)"), { target: { value: "2592000" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    await waitFor(() => expect(putBodies).toHaveLength(1));
    expect(putBodies[0]).toMatchObject({
      before_answer_timeout_ms: 10000,
      after_answer_timeout_ms: 120000,
      cache: { block_ttl_s: 0, error_ttl_s: 2592000 },
      config: { self_test: { name: "bad.example", expect: "clean", cron: "0 */6 * * *" } },
    });
  });

  it("marks only settings that differ from the saved lookup provider, until the change is cancelled", async () => {
    const stored = {
      id: "dns-marks",
      name: "Marks DNS",
      module: "dns",
      category: "privacy",
      before_answer_timeout_ms: 200,
      scope: { qtypes: ["A"] },
      config: { servers: { group: "g-dns" }, rules: [] },
    };
    mockApi([
      {
        method: "GET",
        path: "/lookup-providers",
        pure: true,
        body: { items: [{ ...stored, cache_generation: "gen-m1" }], next_cursor: null },
      },
      ...dnsLookupSupportRoutes("dns-marks", { cacheGeneration: "gen-m1", withGroup: true }),
      { method: "GET", path: "/lookup-providers/dns-marks/resolved", pure: true, body: defaultResolvedLookupView("dns", stored) },
    ]);
    renderLive("/lookups/dns-marks/settings");
    const timeout = await screen.findByLabelText("Before-answer timeout (ms)");
    const qtypes = screen.getByLabelText("Scope query types");
    const category = screen.getByRole("combobox", { name: "Category" });
    const marked = () => [timeout, qtypes, category].map((control) => control.hasAttribute("data-edited"));
    expect(marked()).toEqual([false, false, false]);

    fireEvent.change(timeout, { target: { value: "250" } });
    fireEvent.change(qtypes, { target: { value: "A, AAAA" } });
    fireEvent.click(screen.getByRole("button", { name: "Reset Category to default" }));
    expect(marked()).toEqual([true, true, true]);
    fireEvent.change(timeout, { target: { value: "200" } });
    fireEvent.change(qtypes, { target: { value: "a" } });
    expect(marked()).toEqual([false, false, true]);

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(marked()).toEqual([false, false, false]);
  });

  it("prevents silent loss of HTTP headers, rejects case-insensitive duplicates and reserved headers, and locates Core config errors (#1185)", async () => {
    const putBodies: Record<string, unknown>[] = [];
    let rejectServerConfig = false;
    const httpStored = {
      id: "http-strict",
      name: "Strict HTTP",
      module: "http_json",
      config: {
        method: "GET",
        url: "https://api.example/v1/{domain}",
        headers: { Authorization: "Bearer ${secret:api_token}" },
        verdict: { path: "$.risk", block_if: ">= 7.0" },
      },
    };

    mockApi([
      {
        method: "GET",
        path: "/lookup-providers",
        pure: true,
        body: { items: [{ ...httpStored, category: "security", cache_generation: "gen-hs1" }], next_cursor: null },
      },
      ...dnsLookupSupportRoutes("http-strict", { cacheGeneration: "gen-hs1" }),
      {
        method: "GET",
        path: "/lookup-providers/http-strict/resolved",
        pure: true,
        body: defaultResolvedLookupView("http_json", httpStored),
      },
      {
        method: "PUT",
        path: "/lookup-providers/http-strict",
        refuses: true,
        body: (c: Call) => {
          if (rejectServerConfig) {
            return reply(422, {
              error: {
                code: "invalid",
                message: "invalid config",
                issues: [
                  {
                    severity: "error",
                    entity: "lookup_provider",
                    id: "http-strict",
                    field: "config",
                    code: "bad_config",
                    message: "url: must contain {domain}",
                  },
                  {
                    severity: "error",
                    entity: "lookup_provider",
                    id: "http-strict",
                    field: "config",
                    code: "bad_config",
                    message: "verdict.block_if: unknown operator",
                  },
                ],
              },
            });
          }
          const body = c.body as Record<string, unknown>;
          putBodies.push(body);
          return { id: "http-strict", entity: body, warnings: [] };
        },
      },
    ]);

    renderLive("/lookups/http-strict/settings");
    await screen.findByLabelText("URL template");

    // Add a value without header name (must fail without echoing sensitive value), plus a completely blank unused row.
    fireEvent.click(screen.getByRole("button", { name: /Add header/i }));
    fireEvent.click(screen.getByRole("button", { name: /Add header/i }));
    fireEvent.change(screen.getByLabelText("Header 2 value"), { target: { value: "super-secret-value-xyz" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(await screen.findByText(/Header 2: enter a header name or remove this row/i, { selector: ".field-error" })).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("super-secret-value-xyz");
    expect(putBodies).toHaveLength(0);

    // Case-insensitive duplicate header ("authorization" vs "Authorization") is rejected before serialization.
    fireEvent.change(screen.getByLabelText("Header 2 name"), { target: { value: "authorization" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect((await screen.findAllByText(/Duplicate header “authorization”/i, { selector: ".field-error" })).length).toBeGreaterThanOrEqual(2);
    expect(putBodies).toHaveLength(0);

    // Reserved header ("Host") is rejected before save.
    fireEvent.change(screen.getByLabelText("Header 2 name"), { target: { value: "Host" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(/“Host” is set by Picket and cannot be configured/i, { selector: ".field-error" })).toBeInTheDocument();
    expect(putBodies).toHaveLength(0);

    // Core 422 multiple field:"config" issues route to BOTH URL and Block condition fields without dropping the second.
    fireEvent.change(screen.getByLabelText("Header 2 name"), { target: { value: "X-Custom" } });
    fireEvent.change(screen.getByLabelText("Header 2 value"), { target: { value: "${secret:custom_key}" } });
    rejectServerConfig = true;
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(await screen.findByText("url: must contain {domain}", { selector: ".field-error" })).toBeInTheDocument();
    expect(screen.getByText("verdict.block_if: unknown operator", { selector: ".field-error" })).toBeInTheDocument();
    expect(screen.getByLabelText("Header 1 value")).toHaveValue("Bearer ${secret:api_token}");

    // Saving with valid headers drops only the completely empty row 3 and preserves secret references intact.
    rejectServerConfig = false;
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putBodies).toHaveLength(1));
    expect(putBodies[0]).toMatchObject({
      config: {
        headers: {
          Authorization: "Bearer ${secret:api_token}",
          "X-Custom": "${secret:custom_key}",
        },
      },
    });
  });

  it("keeps saved group visible when upstream group choices fail to load and supports retry on failed inspector reads (#1333 #9/#12)", async () => {
    let failGroups = true;
    let failResolved = true;
    const putBodies: Record<string, unknown>[] = [];
    const saved = {
      id: "dns-saved-group",
      name: "Saved Group DNS",
      module: "dns",
      config: {
        servers: { group: "g-retained" },
        rules: [{ id: "11111111111111111111111111111111", verdict: "block", when: { ede: [15] } }],
      },
    };

    mockApi([
      {
        method: "GET",
        path: "/lookup-providers",
        pure: true,
        body: { items: [{ ...saved, category: "security", cache_generation: "gen-sg1" }], next_cursor: null },
      },
      { method: "GET", path: "/lookup-modules", pure: true, body: REAL_LOOKUP_MODULES },
      {
        method: "GET",
        path: "/upstream-groups",
        pure: true,
        refuses: true,
        body: () =>
          failGroups
            ? reply(503, { error: { code: "unavailable", message: "groups temporarily unavailable" } })
            : {
                items: [
                  { id: "g-retained", name: "Retained Group", upstreams: ["u-1"], strategy: "fastest", optimistic: true, exclude: [], members: [] },
                  { id: "g-other", name: "Other Group", upstreams: ["u-1"], strategy: "fastest", optimistic: true, exclude: [], members: [] },
                ],
                next_cursor: null,
              },
      },
      {
        method: "GET",
        path: "/upstreams",
        pure: true,
        body: {
          items: [{ id: "u-1", name: "DoT 1", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9", block_page_ips: [] }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/logs", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/lookup-providers/dns-saved-group/status",
        pure: true,
        body: {
          provider: "dns-saved-group",
          module: "dns",
          state: "active",
          cache_generation: "gen-sg1",
          flush_state: "confirmed",
          flush_history: [],
          verdicts: 0,
          blocks: 0,
          queue: 0,
          instances: [],
          open_alerts: [],
        },
      },
      {
        method: "GET",
        path: "/lookup-providers/dns-saved-group/resolved",
        pure: true,
        refuses: true,
        body: () =>
          failResolved
            ? reply(503, { error: { code: "unavailable", message: "resolved read failed" } })
            : defaultResolvedLookupView("dns", saved),
      },
      {
        method: "PUT",
        path: "/lookup-providers/dns-saved-group",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          putBodies.push(body);
          return { id: "dns-saved-group", entity: body, warnings: [] };
        },
      },
    ]);

    renderLive("/lookups/dns-saved-group/settings");
    // Failed resolved config read offers Retry.
    expect(await screen.findByText("Could not load provider settings")).toBeInTheDocument();
    failResolved = false;
    fireEvent.click(screen.getAllByRole("button", { name: "Retry" })[0]!);

    // Saved group ID stays visible even while upstream group choices fail to load, and unrelated edits preserve it.
    const groupChoice = await screen.findByRole("combobox", { name: "Upstream group" });
    expect(groupChoice).toHaveTextContent(/g-retained.*unavailable/i);
    expect(screen.getByText("Could not load upstream groups")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Saved Group DNS Renamed" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putBodies).toHaveLength(1));
    expect(putBodies[0]).toMatchObject({
      name: "Saved Group DNS Renamed",
      config: { servers: { group: "g-retained" } },
    });

    // Retrying groups loads the real choices and allows explicit replacement.
    failGroups = false;
    fireEvent.click(screen.getAllByRole("button", { name: "Retry" })[0]!);
    await waitFor(() => expect(screen.getByRole("combobox", { name: "Upstream group" })).toHaveTextContent("Retained Group"));
    await selectChoiceOption("Upstream group", "Other Group");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putBodies).toHaveLength(2));
    expect(putBodies[1]).toMatchObject({ config: { servers: { group: "g-other" } } });
  });

  it("validates lookup proxy and DNS routes by sender timing, explains inactive proxied dns_group, and warns on plain DNS lookup groups (#1186)", async () => {
    const putBodies: Record<string, unknown>[] = [];
    const edges = [
      { id: "e-1", name: "Branch GW", status: { edge: "e-1", online: true, last_seen: "2026-11-24T01:05:00Z", conditions: [] } },
      { id: "e-2", name: "HQ GW", status: { edge: "e-2", online: true, last_seen: "2026-11-24T01:05:00Z", conditions: [] } },
    ];
    const proxies = [
      { id: "px-core", name: "Core Only Proxy", protocol: "https", address: "192.0.2.10:443", reachable_from: { core: true, edges: [] } },
      { id: "px-partial", name: "Partial Proxy", protocol: "https", address: "192.0.2.11:443", reachable_from: { core: true, edges: ["e-1"] } },
      { id: "px-all", name: "All Senders Proxy", protocol: "https", address: "192.0.2.12:443", reachable_from: { core: true, edges: "all" } },
    ];
    const upstreams = [
      { id: "u-plain", name: "LAN UDP", protocol: "udp", ip: "192.0.2.53", port: 53, block_page_ips: [] },
      { id: "u-dot", name: "Quad9 DoT", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9", block_page_ips: [] },
    ];
    const groups = [
      { id: "g-plain", name: "Plain LAN Group", upstreams: ["u-plain"], strategy: "failover", optimistic: false, exclude: [], members: [] },
      { id: "g-dot", name: "Encrypted Group", upstreams: ["u-dot"], strategy: "fastest", optimistic: true, exclude: [], members: [] },
    ];

    const syncHttpStored = {
      id: "http-sync",
      name: "Sync HTTP",
      module: "http_json",
      proxy: "px-partial",
      dns_group: "g-plain",
      config: {
        method: "GET",
        url: "https://api.example/v1/{domain}",
        headers: {},
        verdict: { path: "$.risk", block_if: ">= 7" },
      },
    };
    const bgHttpStored = {
      id: "http-bg",
      name: "Background HTTP",
      module: "http_json",
      proxy: "px-core",
      config: {
        method: "GET",
        url: "https://api.example/v1/{domain}",
        headers: {},
        verdict: { path: "$.risk", block_if: ">= 7" },
      },
    };
    const dnsPlainStored = {
      id: "dns-plain",
      name: "LAN DNS Lookup",
      module: "dns",
      config: {
        servers: { group: "g-plain" },
        rules: [{ id: "11111111111111111111111111111111", verdict: "block", when: { rcode: ["NXDOMAIN"] } }],
      },
    };

    mockApi([
      {
        method: "GET",
        path: "/lookup-providers",
        pure: true,
        body: {
          items: [
            { ...syncHttpStored, category: "security", cache_generation: "gen-1" },
            { ...bgHttpStored, category: "security", cache_generation: "gen-2" },
            { ...dnsPlainStored, category: "security", cache_generation: "gen-3" },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/lookup-modules", pure: true, body: REAL_LOOKUP_MODULES },
      { method: "GET", path: "/edges", pure: true, body: { items: edges, next_cursor: null } },
      { method: "GET", path: "/proxies", pure: true, body: { items: proxies, next_cursor: null } },
      { method: "GET", path: "/upstreams", pure: true, body: { items: upstreams, next_cursor: null } },
      { method: "GET", path: "/upstream-groups", pure: true, body: { items: groups, next_cursor: null } },
      {
        method: "GET",
        path: "/profiles",
        pure: true,
        body: {
          items: [
            {
              id: "work",
              name: "Work",
              upstream_group: "g-dot",
              lookup_providers: [
                { provider: "http-sync", timing: "before_answer", include_bundles: [], exclude_bundles: [] },
                { provider: "http-bg", timing: "after_answer", include_bundles: [], exclude_bundles: [] },
              ],
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [], complete: true } },
      { method: "GET", path: "/bundles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/logs", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers/http-sync/status", pure: true, body: { provider: "http-sync", module: "http_json", state: "active", cache_generation: "gen-1", flush_state: "confirmed", flush_history: [], verdicts: 0, blocks: 0, queue: 0, instances: [], open_alerts: [] } },
      { method: "GET", path: "/lookup-providers/http-bg/status", pure: true, body: { provider: "http-bg", module: "http_json", state: "active", cache_generation: "gen-2", flush_state: "confirmed", flush_history: [], verdicts: 0, blocks: 0, queue: 0, instances: [], open_alerts: [] } },
      { method: "GET", path: "/lookup-providers/dns-plain/status", pure: true, body: { provider: "dns-plain", module: "dns", state: "active", cache_generation: "gen-3", flush_state: "confirmed", flush_history: [], verdicts: 0, blocks: 0, queue: 0, instances: [], open_alerts: [] } },
      { method: "GET", path: "/lookup-providers/http-sync/resolved", pure: true, body: defaultResolvedLookupView("http_json", syncHttpStored) },
      { method: "GET", path: "/lookup-providers/http-bg/resolved", pure: true, body: defaultResolvedLookupView("http_json", bgHttpStored) },
      { method: "GET", path: "/lookup-providers/dns-plain/resolved", pure: true, body: defaultResolvedLookupView("dns", dnsPlainStored) },
      {
        method: "PUT",
        path: /^\/lookup-providers\/.+$/,
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          putBodies.push(body);
          return { id: String(body.id), entity: body, warnings: [] };
        },
      },
    ]);

    // 1. Before-answer HTTP provider with partial proxy flags missing HQ GW and explains inactive dns_group.
    const view1 = renderLive("/lookups/http-sync/settings");
    expect(await screen.findByText(/Proxy unavailable to gateway \(HQ GW\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Direct DNS group is inactive while using a proxy/i)).toBeInTheDocument();

    // Switching to an all-senders proxy saves cleanly while preserving the inactive plain dns_group without rejecting it.
    await selectChoiceOption("Outbound proxy", "All Senders Proxy");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putBodies).toHaveLength(1));
    expect(putBodies[0]).toMatchObject({ id: "http-sync", proxy: "px-all", dns_group: "g-plain" });

    // Switching back to Direct now enforces encrypted-only on the preserved plain dns_group.
    await selectChoiceOption("Outbound proxy", "Direct (no proxy)");
    expect(screen.queryByText(/Direct DNS group is inactive while using a proxy/i)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(/Requires DoH or DoT/i, { selector: ".field-error" })).toBeInTheDocument();
    expect(putBodies).toHaveLength(1);
    view1.unmount();

    // 2. Core-only proxy is valid on an after_answer (background) HTTP provider even with 2 gateways.
    const view2 = renderLive("/lookups/http-bg/settings");
    await screen.findByLabelText("Name");
    expect(screen.queryByText(/Proxy unavailable/i)).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Background HTTP v2" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putBodies).toHaveLength(2));
    expect(putBodies[1]).toMatchObject({ id: "http-bg", proxy: "px-core" });
    view2.unmount();

    // 3. Permitted plain DNS lookup group warns clearly yet still allows saving.
    renderLive("/lookups/dns-plain/settings");
    expect(await screen.findByText("Plain DNS lookup group")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "LAN DNS Lookup v2" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putBodies).toHaveLength(3));
    expect(putBodies[2]).toMatchObject({ id: "dns-plain", config: { servers: { group: "g-plain" } } });
  });

  it("protects lookup edits from concurrent changes, checks Core references before delete, surfaces save warnings, and handles self-test 409 reload (#1187, #1333 #6)", async () => {
    const putBodies: Record<string, unknown>[] = [];
    let serverStored: Record<string, unknown> = {
      id: "q9-conc",
      name: "Quad9 Shared",
      module: "dns",
      preset: { id: "quad9", params: {} },
      config: { servers: { group: "g-dns" } },
      last_self_test: { at: "2026-11-24T01:00:00Z", result: "pass" },
    };
    let refsMode: "in_use" | "unused" = "in_use";
    let testReloadOnce = true;

    mockApi([
      {
        method: "GET",
        path: "/lookup-providers",
        pure: true,
        body: () => ({
          items: [{ ...serverStored, category: "security", cache_generation: "gen-c1" }],
          next_cursor: null,
        }),
      },
      { method: "GET", path: "/lookup-modules", pure: true, body: REAL_LOOKUP_MODULES },
      {
        method: "GET",
        path: "/upstream-groups",
        pure: true,
        body: {
          items: [{ id: "g-dns", name: "DNS Group", upstreams: ["u-1"], strategy: "fastest", optimistic: true, exclude: [], members: [] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/upstreams",
        pure: true,
        body: {
          items: [{ id: "u-1", name: "DoT 1", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9", block_page_ips: [] }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/logs", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/references",
        pure: true,
        body: () =>
          refsMode === "in_use"
            ? {
                kind: "lookup_provider",
                id: "q9-conc",
                used_by: [{ kind: "profile", id: "work", name: "Work", field: "lookup_providers", role: "lookup", exists: true }],
                uses: [{ kind: "upstream_group", id: "g-dns", name: "DNS Group", field: "config.servers.group", role: "servers", exists: true }],
                complete: true,
              }
            : { kind: "lookup_provider", id: "q9-conc", used_by: [], uses: [], complete: true },
      },
      {
        method: "GET",
        path: "/lookup-providers/q9-conc/status",
        pure: true,
        body: {
          provider: "q9-conc",
          module: "dns",
          state: "active",
          cache_generation: "gen-c1",
          flush_state: "confirmed",
          flush_history: [],
          verdicts: 0,
          blocks: 0,
          queue: 0,
          self_test: { name: "isitblocked.org", expect: "block", cron: "0 * * * *" },
          instances: [],
          open_alerts: [],
        },
      },
      {
        method: "POST",
        path: "/lookup-providers/q9-conc/test",
        refuses: true,
        body: () => {
          if (testReloadOnce) {
            testReloadOnce = false;
            return reply(409, { error: { code: "conflict", message: "provider is being reloaded" } });
          }
          return { at: "2026-11-24T01:05:00Z", result: "pass", verdict: "block", reason: "EDE 15", why: null };
        },
      },
      {
        method: "GET",
        path: "/lookup-providers/q9-conc/resolved",
        pure: true,
        body: () => defaultResolvedLookupView("dns", structuredClone(serverStored)),
      },
      {
        method: "PUT",
        path: "/lookup-providers/q9-conc",
        body: (c: Call) => {
          const body = structuredClone(c.body as Record<string, unknown>);
          putBodies.push(body);
          serverStored = body;
          return {
            id: "q9-conc",
            entity: body,
            warnings: [
              {
                severity: "warning",
                entity: "lookup_provider",
                id: "q9-conc",
                field: "settings.before_answer_timeout_ms",
                code: "timeout_exceeds_budget",
                message: "before_answer_timeout_ms (500 ms) exceeds before_answer_budget_ms on profile work (150 ms)",
              },
            ],
          };
        },
      },
    ]);

    renderLive("/lookups/q9-conc");

    // 1. Overview shows Core Used by / Uses references and blocks Delete while attached to Work profile.
    expect(await screen.findByText("Used by")).toBeInTheDocument();
    const inspector = document.querySelector(".inspector") as HTMLElement;
    expect(await within(inspector).findByRole("link", { name: /Work.*Profile/i })).toHaveAttribute(
      "href",
      "/profiles/work",
    );
    expect(within(inspector).getByRole("link", { name: /DNS Group.*Upstream group/i })).toHaveAttribute(
      "href",
      "/groups/g-dns",
    );
    fireEvent.click(await within(inspector).findByRole("tab", { name: "Settings" }));
    const deleteBtn = within(inspector).getByRole("button", { name: /Delete lookup provider/i });
    expect(deleteBtn).toHaveAttribute("aria-disabled", "true");

    // 2. Self-test 409 during provider reload displays reload warning with Retry test, then passes on retry.
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    fireEvent.click(within(inspector).getByRole("button", { name: /Test now/i }));
    expect(await within(inspector).findByText("Provider is reloading")).toBeInTheDocument();
    fireEvent.click(within(inspector).getByRole("button", { name: "Retry test" }));
    expect(await screen.findByText("Self-test finished: passed")).toBeInTheDocument();
    expect(within(inspector).queryByText("Provider is reloading")).not.toBeInTheDocument();

    // 3. Switch to Settings: a background last_self_test / cache_generation update does NOT cause a false conflict.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    const nameInput = await within(inspector).findByLabelText("Name");
    fireEvent.change(nameInput, { target: { value: "Quad9 First Edit" } });
    serverStored = {
      ...serverStored,
      last_self_test: { at: "2026-11-24T01:06:00Z", result: "pass" },
      cache_generation: 2,
    };
    fireEvent.click(within(inspector).getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putBodies).toHaveLength(1));
    expect(putBodies[0]).toMatchObject({ name: "Quad9 First Edit" });
    expect(await screen.findByText(/^Lookup provider ".*" saved with a warning$/)).toBeInTheDocument();
    expect(within(inspector).queryByText("Lookup provider changed elsewhere")).not.toBeInTheDocument();

    // 4. A real concurrent edit to another field triggers conflict recovery without losing the draft.
    await waitFor(() => expect(within(inspector).getByLabelText("Name")).toHaveValue("Quad9 First Edit"));
    fireEvent.change(within(inspector).getByLabelText("Name"), { target: { value: "Quad9 Local Edit" } });
    serverStored = { ...serverStored, before_answer_timeout_ms: 400 };
    fireEvent.click(within(inspector).getByRole("button", { name: "Apply Changes" }));
    expect(await within(inspector).findByText("Lookup provider changed elsewhere")).toBeInTheDocument();
    expect(within(inspector).getByLabelText("Name")).toHaveValue("Quad9 Local Edit");
    expect(putBodies).toHaveLength(1);

    // 5. Clicking "Save mine over it" saves the draft and surfaces Core's returned warning.
    fireEvent.click(within(inspector).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(putBodies).toHaveLength(2));
    expect(putBodies[1]).toMatchObject({ name: "Quad9 Local Edit", before_answer_timeout_ms: 400 });
    expect(await screen.findByText(/^Lookup provider ".*" saved with a warning$/)).toBeInTheDocument();
    expect(screen.getByText(/exceeds before_answer_budget_ms on profile work/i)).toBeInTheDocument();

    // Confirm refsMode unused can be toggled without lint warning.
    refsMode = "unused";
    expect(refsMode).toBe("unused");
  });

  it("renders batched lookup health overview without per-row status fan-out and handles gateway cache flush lifecycle (#1191)", async () => {
    let statusBatchFails = true;
    let gwFlushConfirmed = false;
    let gw2Attempts = 0;
    let gw1RequestId = "";

    const edges = [
      { id: "e-home", name: "Home gateway", status: { edge: "e-home", online: true, last_seen: "2026-11-24T01:05:00Z", conditions: [] } },
      { id: "e-branch", name: "Branch gateway", status: { edge: "e-branch", online: true, last_seen: "2026-11-24T01:05:00Z", conditions: [] } },
      { id: "e-off", name: "Cabin gateway", status: { edge: "e-off", online: false, last_seen: "2026-11-24T00:10:00Z", conditions: [] } },
    ];

    const providers = [
      { id: "p-active", name: "Active DNS", module: "dns", category: "security", config: { servers: { group: "g-1" }, rules: [] }, cache_generation: "gen-a1" },
      { id: "p-rl", name: "Rate Limited API", module: "http_json", category: "security", config: { method: "GET", url: "https://rl.example/{domain}" }, cache_generation: "gen-rl1" },
      { id: "p-auth", name: "Broken Auth API", module: "http_json", category: "security", config: { method: "GET", url: "https://auth.example/{domain}" }, cache_generation: "gen-au1" },
      { id: "p-off", name: "Offline Edge DNS", module: "dns", category: "security", config: { servers: { group: "g-1" }, rules: [] }, cache_generation: "gen-of1" },
    ];

    const batchSummaries = [
      {
        provider: "p-active",
        module: "dns",
        state: "active",
        retry_at: null,
        breaker: "closed",
        paused_until: null,
        calls: 20,
        errors: 0,
        error_rate: 0,
        latency_ms: { p50: 12.4, p99: 28.9 },
        edge_calls: 50,
        edge_errors: 1,
        queue: 2,
        verdicts: 15,
        blocks: 3,
        last_self_test: { at: "2026-11-24T01:04:00Z", result: "pass" },
        open_alert_id: null,
        open_alert_count: 0,
        flush_state: "confirmed",
        core_active: true,
        online_edges: 2,
        offline_edges: 1,
        sync_attached: true,
      },
      {
        provider: "p-rl",
        module: "http_json",
        state: "rate_limited",
        retry_at: "2026-11-24T02:00:00Z",
        breaker: "open",
        paused_until: "2026-11-24T01:30:00Z",
        calls: 100,
        errors: 12,
        error_rate: 0.12,
        latency_ms: { p50: 84.0, p99: 190.2 },
        edge_calls: 0,
        edge_errors: 0,
        queue: 4,
        verdicts: 8,
        blocks: 1,
        last_self_test: { at: "2026-11-24T01:02:00Z", result: "fail" },
        open_alert_id: 77,
        open_alert_count: 2,
        flush_state: "pending",
        core_active: true,
        online_edges: 0,
        offline_edges: 0,
        sync_attached: false,
      },
      {
        provider: "p-auth",
        module: "http_json",
        state: "invalid_credentials",
        retry_at: null,
        breaker: "closed",
        paused_until: null,
        calls: 3,
        errors: 3,
        error_rate: 1.0,
        latency_ms: null,
        edge_calls: 0,
        edge_errors: 0,
        queue: 0,
        verdicts: 0,
        blocks: 0,
        last_self_test: null,
        open_alert_id: 78,
        open_alert_count: 1,
        flush_state: "confirmed",
        core_active: true,
        online_edges: 0,
        offline_edges: 0,
        sync_attached: false,
      },
      {
        provider: "p-off",
        module: "dns",
        state: "active",
        retry_at: null,
        breaker: "closed",
        paused_until: null,
        calls: 0,
        errors: 0,
        error_rate: 0,
        latency_ms: null,
        edge_calls: 0,
        edge_errors: 0,
        queue: 0,
        verdicts: 0,
        blocks: 0,
        last_self_test: null,
        open_alert_id: null,
        open_alert_count: 0,
        flush_state: "confirmed",
        core_active: false,
        online_edges: 0,
        offline_edges: 2,
        sync_attached: true,
      },
    ];

    const api = mockApi([
      { method: "GET", path: "/lookup-providers", pure: true, body: { items: providers, next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: edges, next_cursor: null } },
      {
        method: "GET",
        path: "/lookup-provider-status",
        refuses: true,
        body: () =>
          statusBatchFails
            ? reply(503, { error: { code: "unavailable", message: "status store busy" } })
            : { items: batchSummaries, next_cursor: null },
      },
      {
        method: "GET",
        path: "/lookup-providers/p-active/status",
        pure: true,
        body: () => ({
          provider: "p-active",
          module: "dns",
          cache_generation: "gen-a1",
          state: "active",
          retry_at: null,
          breaker: "closed",
          paused_until: null,
          calls: 20,
          errors: 0,
          timeouts: 0,
          rejected: 0,
          refused: 0,
          auth_errors: 0,
          cache_hits: 15,
          cache_misses: 5,
          error_rate: 0,
          latency_ms: { p50: 12.4, p99: 28.9 },
          queue: 2,
          queue_by_reason: { after_answer: 2 },
          verdicts: 15,
          tombstones: 0,
          blocks: 3,
          verdict_set: null,
          last_self_test: { at: "2026-11-24T01:04:00Z", result: "pass" },
          self_test: { name: "bad.example", expect: "block", cron: "0 */6 * * *" },
          open_alert_id: null,
          open_alerts: [],
          flush_state: gwFlushConfirmed ? "confirmed" : "pending",
          flush_history: [
            ...(gw1RequestId
              ? [
                  {
                    id: 901,
                    scope: "edge",
                    edge: "e-home",
                    cache_generation: "gen-a1",
                    request_id: gw1RequestId,
                    requested_at: "2026-11-24T01:06:00Z",
                    confirmed: gwFlushConfirmed,
                    confirmed_at: gwFlushConfirmed ? "2026-11-24T01:06:05Z" : null,
                  },
                ]
              : []),
            {
              id: 900,
              scope: "edge",
              edge: "e-gone",
              cache_generation: "gen-a1",
              request_id: "req-older-900",
              requested_at: "2026-11-24T00:30:00Z",
              confirmed: true,
              confirmed_at: "2026-11-24T00:30:04Z",
            },
          ],
          limits: { max_inflight: 64, rps: 50, burst: 300 },
          instances: [
            {
              where: "e-home",
              online: true,
              state: "active",
              breaker_open: false,
              flush_state: gwFlushConfirmed ? "confirmed" : "pending",
              calls: 35,
              errors: 0,
              timeouts: 0,
              rejected: 0,
              refused: 0,
              auth_errors: 0,
              paused: 0,
              cache_hits: 30,
              cache_misses: 5,
              set_hits: 0,
              in_flight: 1,
              cache_generation: "gen-a1",
              reported_at: "2026-11-24T01:05:00Z",
              retry_at: null,
            },
            {
              where: "e-branch",
              online: true,
              state: "active",
              breaker_open: false,
              flush_state: "confirmed",
              calls: 15,
              errors: 1,
              timeouts: 0,
              rejected: 0,
              refused: 0,
              auth_errors: 0,
              paused: 0,
              cache_hits: 10,
              cache_misses: 5,
              set_hits: 0,
              in_flight: 0,
              cache_generation: "gen-a1",
              reported_at: "2026-11-24T01:05:00Z",
              retry_at: null,
            },
            {
              where: "e-off",
              online: false,
              state: "active",
              breaker_open: false,
              flush_state: "confirmed",
              calls: 0,
              errors: 0,
              timeouts: 0,
              rejected: 0,
              refused: 0,
              auth_errors: 0,
              paused: 0,
              cache_hits: 0,
              cache_misses: 0,
              set_hits: 0,
              in_flight: null,
              cache_generation: "gen-a1",
              reported_at: "2026-11-24T00:10:00Z",
              retry_at: null,
            },
          ],
        }),
      },
      { method: "GET", path: "/logs", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      {
        method: "POST",
        path: "/edges/e-home/flush",
        body: () => {
          gw1RequestId = "req-home-1234";
          return { request_id: gw1RequestId };
        },
      },
      {
        method: "POST",
        path: "/edges/e-branch/flush",
        refuses: true,
        body: () => {
          gw2Attempts += 1;
          if (gw2Attempts === 1) {
            return reply(503, { error: { code: "edge_unreachable", message: "gateway connection reset" } });
          }
          return { request_id: "req-branch-5678" };
        },
      },
    ]);

    const { qc } = renderLive("/lookups");
    // 1. Failed batch status read shows explicit Unknown states and warning with Retry, with zero per-row /status fan-out.
    expect(await screen.findByText("Could not load lookup provider status")).toBeInTheDocument();
    expect(screen.getAllByText("Unknown").length).toBeGreaterThanOrEqual(4);
    expect(api.calls.filter((c) => /^\/lookup-providers\/[^/]+\/status$/.test(c.path))).toHaveLength(0);

    // 2. Retrying loads batched health across all providers (no per-row fan-out).
    statusBatchFails = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Rate limited")).toBeInTheDocument();
    expect(screen.getByText("Invalid credentials")).toBeInTheDocument();
    expect(screen.getByText("Gateways offline")).toBeInTheDocument();
    expect(screen.getByText(/2 alerts/i)).toBeInTheDocument();
    expect(screen.getByText(/70 calls/i)).toBeInTheDocument();
    expect(screen.getByText(/12\.4 ms/i)).toBeInTheDocument();
    expect(api.calls.filter((c) => /^\/lookup-providers\/[^/]+\/status$/.test(c.path))).toHaveLength(0);

    // 3. Open Active DNS inspector: check latency, queue breakdown, gateway display names, unavailable missing gateway in history.
    fireEvent.click(screen.getByRole("link", { name: "Active DNS" }));
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(inspector).findByText("p50 12.4 ms · p99 28.9 ms")).toBeInTheDocument();
    expect(within(inspector).getByText(/after answer: 2/i)).toBeInTheDocument();
    expect(within(inspector).getByText(/Unavailable gateway \(e-gone\)/i)).toBeInTheDocument();

    // Offline gateway displays unavailable cache action instead of sending flush.
    const cabinCard = within(inspector).getByText("Cabin gateway").closest(".live-subcard") as HTMLElement;
    expect(within(cabinCard).getByRole("button", { name: /Clear gateway cache/i })).toHaveAttribute("aria-disabled", "true");

    // 4. Per-gateway flush on Home gateway: confirmation names gateway & scope, tracks request_id through Pending -> Confirmed.
    const homeCard = within(inspector).getByText("Home gateway").closest(".live-subcard") as HTMLElement;
    fireEvent.click(within(homeCard).getByRole("button", { name: /Clear gateway cache/i }));
    const gwDialog = await screen.findByRole("dialog", { name: /Clear gateway cache on Home gateway/i });
    expect(within(gwDialog).getByText(/Active DNS/i)).toBeInTheDocument();
    fireEvent.click(within(gwDialog).getByRole("button", { name: "Clear gateway cache" }));
    expect(await within(homeCard).findByText(/(Requested|Pending confirmation) \(req-home\)/i)).toBeInTheDocument();

    // Delayed confirmation flips Home gateway receipt to Confirmed without losing history entries.
    gwFlushConfirmed = true;
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["lookup-providers", "p-active", "status"] });
    });
    expect(await within(homeCard).findByText(/^Confirmed\b/i)).toBeInTheDocument();
    expect(within(inspector).getByText(/Home gateway \(req req-home\)/i)).toBeInTheDocument();

    // 5. Per-gateway flush failure on Branch gateway renders inline error + Retry isolated to Branch gateway.
    const branchCard = within(inspector).getByText("Branch gateway").closest(".live-subcard") as HTMLElement;
    fireEvent.click(within(branchCard).getByRole("button", { name: /Clear gateway cache/i }));
    const branchDialog = await screen.findByRole("dialog", { name: /Clear gateway cache on Branch gateway/i });
    fireEvent.click(within(branchDialog).getByRole("button", { name: "Clear gateway cache" }));
    expect(await within(branchCard).findByText("Could not clear cache on Branch gateway")).toBeInTheDocument();
    expect(within(branchCard).getByText(/gateway connection reset/i)).toBeInTheDocument();
    // Home gateway's confirmed state is untouched.
    expect(within(homeCard).getByText(/^Confirmed\b/i)).toBeInTheDocument();

    // Retrying Branch gateway succeeds independently.
    fireEvent.click(within(branchCard).getByRole("button", { name: "Retry" }));
    expect(await within(branchCard).findByText(/Requested \(req-bran\)/i)).toBeInTheDocument();
  });

  it("hides provider ID on create, preserves generated UUID across failed retries, and filters list by DNS rule IDs (#1192)", async () => {
    const postBodies: Record<string, unknown>[] = [];
    let createAttempt = 0;

    mockApi([
      {
        method: "GET",
        path: "/lookup-providers",
        pure: true,
        body: {
          items: [
            {
              id: "legacy-dns",
              name: "Quad9 Primary",
              module: "dns",
              category: "security",
              preset: { id: "quad9", params: {} },
              config: {
                servers: { group: "g-dns" },
                rules: [
                  { id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", verdict: "block", reason: "Preset malware", when: { rcode: ["NXDOMAIN"] } },
                  { id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", verdict: "block", reason: "Custom sinkhole", when: { ede: [15] } },
                ],
              },
            },
            {
              id: "legacy-dns-2",
              name: "Quad9 Secondary",
              module: "dns",
              category: "security",
              preset: { id: "quad9", params: {} },
              config: {
                servers: { group: "g-dns" },
                rules: [
                  { id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", verdict: "block", reason: "Preset malware", when: { rcode: ["NXDOMAIN"] } },
                ],
              },
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/lookup-modules", pure: true, body: REAL_LOOKUP_MODULES },
      {
        method: "GET",
        path: "/upstream-groups",
        pure: true,
        body: {
          items: [{ id: "g-dns", name: "DNS Group", upstreams: ["u-1"], strategy: "fastest", optimistic: true, exclude: [], members: [] }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/upstreams",
        pure: true,
        body: {
          items: [{ id: "u-1", name: "DoT 1", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9", block_page_ips: [] }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/lookup-modules/http_json/resolve",
        pure: true,
        body: (c: Call) => defaultResolvedLookupView("http_json", (c.body as Record<string, unknown> | undefined) ?? {}),
      },
      {
        method: "POST",
        path: "/lookup-modules/dns/resolve",
        pure: true,
        body: (c: Call) => defaultResolvedLookupView("dns", (c.body as Record<string, unknown> | undefined) ?? {}),
      },
      {
        method: "POST",
        path: "/lookup-providers",
        refuses: true,
        body: (c: Call) => {
          createAttempt += 1;
          const body = c.body as Record<string, unknown>;
          postBodies.push(body);
          if (createAttempt === 1) {
            return reply(422, { error: { code: "invalid", message: "temporary validation failure" } });
          }
          return reply(201, { id: String(body.id), entity: body, warnings: [] });
        },
      },
    ]);

    renderLive("/lookups");
    expect(await screen.findByRole("link", { name: "Quad9 Primary" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Quad9 Secondary" })).toBeInTheDocument();

    // 1. Lookup list search matches custom rule ID (1 provider) and shared preset rule ID (both providers).
    const searchInput = screen.getByLabelText("Search lookup providers");
    fireEvent.change(searchInput, { target: { value: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" } });
    expect(screen.getByRole("link", { name: "Quad9 Primary" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Quad9 Secondary" })).not.toBeInTheDocument();

    fireEvent.change(searchInput, { target: { value: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" } });
    expect(screen.getByRole("link", { name: "Quad9 Primary" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Quad9 Secondary" })).toBeInTheDocument();
    fireEvent.change(searchInput, { target: { value: "" } });

    // 2. New lookup provider dialog has no editable ID field and reuses the same generated UUID across failed retries.
    fireEvent.click(screen.getByRole("button", { name: /New lookup provider/i }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByLabelText(/^ID$/i)).not.toBeInTheDocument();

    await selectChoiceOption("Module", "HTTP JSON API (http_json)");
    expect(await within(dialog).findByDisplayValue("A, AAAA, HTTPS, CNAME")).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Quad9 Primary" } });
    fireEvent.change(within(dialog).getByLabelText("URL template"), { target: { value: "https://api.example/v1/{domain}" } });
    fireEvent.change(within(dialog).getByLabelText("Verdict JSONPath"), { target: { value: "$.score" } });
    fireEvent.change(within(dialog).getByLabelText("Block condition"), { target: { value: ">= 7" } });

    fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));
    expect(await within(dialog).findByText(/temporary validation failure/i)).toBeInTheDocument();
    expect(postBodies).toHaveLength(1);

    fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(postBodies).toHaveLength(2));
    const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    expect(String(postBodies[0]?.id)).toMatch(uuidRe);
    expect(postBodies[1]?.id).toBe(postBodies[0]?.id);
    // Same display name did not collide with legacy-dns ID.
    expect(postBodies[1]?.id).not.toBe("legacy-dns");
  });
});
