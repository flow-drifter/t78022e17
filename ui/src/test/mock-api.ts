import { vi } from "vitest";
import fixtures from "./fixtures/core.json";
import alertKinds from "./fixtures/alert-kinds.json";
import { resolveIntent } from "./lookup-core";
import { feedIntentView, feedView, providerIntentView, providerView } from "./feed-core";
import { edgeIntentView, edgeRetentionH, edgeView, profileIntentView, profileView } from "./local-core";
import { NetStore, viewOf } from "./net-model";
import { answerViolations, contractViolations, isJsonType, refusalViolations } from "./contract";
import { deviceAnswer, protectionAnswer, reachAnswer } from "./devices";
import { withRollout } from "./rollout";
import { w5Get } from "./core-w5";

/**
 * Requests a mock answered with success although core would refuse them (test/contract.ts). The
 * test setup fails a test that leaves any here; a route that answers 4xx, or says it `refuses`,
 * models core's refusal itself and isn't checked.
 */
const violations: string[] = [];

export function takeViolations(): string[] {
  return violations.splice(0);
}

/** Notes what core wouldn't send or answer (e.g. a UI event frame a test emits: test/setup.ts). */
export function noteViolations(found: string[]) {
  violations.push(...found);
}

export interface Call {
  method: string;
  path: string;
  query: URLSearchParams;
  headers: Headers;
  body: unknown;
}

export interface Route {
  method?: string;
  /** Path after /api/ui/v1, e.g. `/profiles` or a RegExp. */
  path: string | RegExp;
  status?: number;
  /** The answer, or a function of the call giving it (or a promise of it, to hold the response back). */
  body?: unknown;
  headers?: Record<string, string>;
  /** The route answers core's refusals itself (`reply(4xx, …)` for what core refuses): the contract check is left to it. */
  refuses?: boolean;
  /**
   * A GET route whose body function only reads the test's state (no side effects): the contract
   * may call it for core's state (e.g. the settings' LAN CA, which a stateful mock changes).
   */
  pure?: boolean;
}

const PREFIX = "/api/ui/v1";

const REPLY = Symbol("reply");

/** A route body function's answer with its own status (e.g. a 409 from a stateful mock of core). */
export function reply(status: number, body: unknown): unknown {
  return { [REPLY]: true, status, body };
}

function isReply(v: unknown): v is { status: number; body: unknown } {
  return !!v && typeof v === "object" && Object.hasOwn(v, REPLY);
}

const KINDS = "profiles|proxies|sqs-queues|trust-stores|upstreams|upstream-groups|forward-zones|feed-providers|feeds|bundles|lookup-providers|edges";
const ENTITY_WRITE = new RegExp(`^(POST /(${KINDS})|(PUT|DELETE) /(${KINDS})/[^/]+|POST /edges/pending/[^/]+/approve)$`);

/** Core answers a write of a configuration entity with an `Outcome`: a mock that names no warnings answers that there are none. */
function withWarnings(call: Call, answer: unknown): unknown {
  if (!ENTITY_WRITE.test(`${call.method} ${call.path}`) || !answer || typeof answer !== "object") return answer;
  const id = decodeURIComponent(call.path.split("/")[2] ?? "") || (call.body as { id?: string } | undefined)?.id;
  return { id, warnings: [], ...answer };
}

const NO_ENDPOINT = { error: { code: "not_found", message: "no such UI API endpoint" } };

/**
 * Replaces fetch with a router over `routes`, then the fixtures captured from a real core
 * (GET only; core.json, the catalogue of alert kinds, then the wave-5 captures in core-w5.ts),
 * then `{step_s, series: []}` for metrics, then core's 404 for unknown endpoints.
 */
export function mockApi(routes: Route[] = []) {
  const calls: Call[] = [];
  const fx = fixtures as Record<string, unknown>;
  /**
   * What a GET of `p` answers here without side effects: a static mock route's body or a `pure`
   * route's answer now, else the fixture (test/contract.ts rules that need core's state).
   */
  const lookup = (p: string): unknown => {
    for (const r of routes) {
      if ((r.method ?? "GET") !== "GET" || (typeof r.path === "string" ? r.path !== p : !r.path.test(p))) continue;
      if (typeof r.body !== "function") return r.body;
      if (!r.pure) return undefined;
      const b = (r.body as (c: Call) => unknown)({ method: "GET", path: p, query: new URLSearchParams(), headers: new Headers(), body: undefined });
      return b instanceof Promise || isReply(b) ? undefined : b;
    }
    return fx[p];
  };
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const url = new URL(req.url, window.location.origin);
    const path = url.pathname.startsWith(PREFIX) ? url.pathname.slice(PREFIX.length) || "/" : url.pathname;
    // A JSON body (by its Content-Type) is parsed; any other (a file sent as it is) stays text.
    let body: unknown = undefined;
    const text = req.method === "GET" || req.method === "HEAD" ? "" : await req.text();
    const type = req.headers.get("content-type");
    if (text) {
      try {
        body = isJsonType(type) ? JSON.parse(text) : text;
      } catch {
        body = text;
      }
    }
    const call: Call = { method: req.method, path, query: url.searchParams, headers: req.headers, body };
    calls.push(call);
    const contentType = text ? type : undefined;
    const refused = url.pathname.startsWith(PREFIX) ? contractViolations(req.method, path, url.searchParams, body, lookup, contentType) : [];
    const respond = (status: number, b: unknown, headers: Record<string, string> = {}) => {
      let responseBody: string | null;
      if (status === 204) {
        responseBody = null;
      } else if (typeof b === "string") {
        responseBody = b;
      } else {
        responseBody = JSON.stringify(b);
      }
      return new Response(responseBody, {
        status,
        headers: { "content-type": typeof b === "string" ? "text/plain" : "application/json", ...headers },
      });
    };
    for (const r of routes) {
      if (r.method && r.method !== req.method) continue;
      if (typeof r.path === "string" ? r.path !== path : !r.path.test(path)) continue;
      if ((r.status ?? 200) < 400 && !r.refuses && refused.length) {
        violations.push(...refused);
        return respond(422, { error: { code: "invalid", message: `mock: core would refuse this: ${refused.join("; ")}` } });
      }
      // A body function may answer later (a promise): a response held back while the test acts.
      const b = typeof r.body === "function" ? await (r.body as (c: Call) => unknown)(call) : r.body;
      const [status, raw] = isReply(b) ? [b.status, b.body ?? {}] : [r.status ?? 200, b ?? {}];
      const answer = status < 300 ? withWarnings(call, withRollout(path, raw)) : withRollout(path, raw);
      // An error core can't give on an endpoint whose refusals the UI tells apart, or not for this
      // request (test/contract.ts), and an answer the UI reads a new field of in another shape.
      if (url.pathname.startsWith(PREFIX)) violations.push(...refusalViolations(req.method, path, status, answer, refused), ...answerViolations(req.method, path, status, answer));
      return respond(status, answer, r.headers);
    }
    if (refused.length) {
      violations.push(...refused);
      return respond(422, { error: { code: "invalid", message: `mock: core would refuse this: ${refused.join("; ")}` } });
    }
    if (req.method === "GET" && Object.hasOwn(fx, path)) return respond(200, withRollout(path, fx[path]));
    // A device, and its protection, from the devices and profiles served here (test/devices.ts).
    const devicesToo = (p: string) => lookup(p) ?? (p === "/devices" ? w5Get(p, new URLSearchParams()) : undefined);
    const device = req.method === "GET" ? deviceAnswer(path, devicesToo) : undefined;
    if (device !== undefined) return device ? respond(200, device) : respond(404, { error: { code: "not_found", message: "no edge's UniFi controller lists a device with this ID" } });
    const protection = req.method === "GET" ? (protectionAnswer(path, devicesToo) ?? reachAnswer(path, devicesToo)) : undefined;
    if (protection !== undefined) return respond(200, protection);
    // What needs a person (web/attention.rs), for a core that serves no route of its own for it:
    // nothing on its way to an alert, and the open alerts served here grouped and counted as Core does.
    if (req.method === "GET" && path === "/attention") {
      type MockAlert = {
        id?: number;
        kind?: string;
        area?: string;
        severity?: string;
        state?: string;
        first_seen?: string;
        last_seen?: string;
        edge?: string | null;
        feed?: string | null;
        feed_provider?: string | null;
        profile?: string | null;
        upstream?: string | null;
        lookup_provider?: string | null;
        bundle?: string | null;
      };
      const open = ((lookup("/alerts") as { items?: MockAlert[] } | undefined)?.items ?? []).filter(
        (a) => a.state !== "resolved",
      );
      const by_area: Record<string, number> = { traffic: 0, lists: 0, health: 0 };
      const by_severity: Record<string, number> = { info: 0, warning: 0, critical: 0 };
      const by_kind: Record<string, number> = {};
      const severityRank: Record<string, number> = { critical: 2, warning: 1 };
      const rankOf = (s?: string) => severityRank[s ?? ""] ?? 0;
      const groups = new Map<string, { key: string; kind: string; area: string; severity: string; count: number; since: string; alert: MockAlert }>();
      for (const a of open) {
        if (a.area) by_area[a.area] = (by_area[a.area] ?? 0) + 1;
        if (a.severity) by_severity[a.severity] = (by_severity[a.severity] ?? 0) + 1;
        if (a.kind) by_kind[a.kind] = (by_kind[a.kind] ?? 0) + 1;
        if (a.severity !== "warning" && a.severity !== "critical" && a.kind !== "feed_added") continue;
        const kind = a.kind ?? "";
        const subject =
          kind === "feed_added" && a.feed_provider
            ? `provider:${a.feed_provider}`
            : (a.edge ?? a.feed ?? a.feed_provider ?? a.profile ?? a.upstream ?? a.lookup_provider ?? a.bundle ?? "");
        const key = `${kind}:${subject}`;
        const since = a.first_seen ?? a.last_seen ?? "";
        const existing = groups.get(key);
        if (!existing) {
          groups.set(key, { key, kind, area: a.area ?? "health", severity: a.severity ?? "info", count: 1, since, alert: a });
        } else {
          existing.count += 1;
          if (since && (!existing.since || since < existing.since)) existing.since = since;
          if (rankOf(a.severity) > rankOf(existing.severity)) existing.severity = a.severity ?? existing.severity;
          if ((a.last_seen ?? "") > (existing.alert.last_seen ?? "")) existing.alert = a;
        }
      }
      const alerts = [...groups.values()].sort((a, b) => {
        const rd = rankOf(b.severity) - rankOf(a.severity);
        if (rd !== 0) return rd;
        const sd = b.since.localeCompare(a.since);
        if (sd !== 0) return sd;
        return a.key.localeCompare(b.key);
      });
      return respond(200, {
        alerts,
        waiting: { config_errors: 0, config_warnings: 0, edges_pending: 0, edges_pending_since: null, secrets_empty: 0, clock_synced: true, write_fault: null },
        watched: [],
        counts: { total: open.length, by_area, by_severity, by_kind },
        state: "ok",
      });
    }
    if (req.method === "GET" && path === "/alerts/counts") {
      const wantState = url.searchParams.get("state");
      const all = ((lookup("/alerts") as { items?: { state?: string; severity?: string; area?: string; kind?: string }[] } | undefined)?.items ?? []).filter((a) => !wantState || a.state === wantState);
      const by_area: Record<string, number> = { traffic: 0, lists: 0, health: 0 };
      const by_severity: Record<string, number> = { info: 0, warning: 0, critical: 0 };
      const by_kind: Record<string, number> = {};
      for (const a of all) {
        if (a.area) by_area[a.area] = (by_area[a.area] ?? 0) + 1;
        if (a.severity) by_severity[a.severity] = (by_severity[a.severity] ?? 0) + 1;
        if (a.kind) by_kind[a.kind] = (by_kind[a.kind] ?? 0) + 1;
      }
      return respond(200, { total: all.length, by_area, by_severity, by_kind });
    }
    if (req.method === "GET" && path === "/diagnostics/sources") {
      const edges = ((lookup("/edges") as { items?: { id?: string; name?: string; status?: { online?: boolean; last_seen?: string | null } }[] } | undefined)?.items ?? []);
      return respond(200, [
        { id: "core", kind: "core", name: "Picket Core", online: true, available: true, last_seen: null, diag_log: null },
        ...edges.filter((e): e is typeof e & { id: string } => typeof e.id === "string" && e.id.length > 0).map((e) => ({
          id: e.id,
          kind: "edge",
          name: e.name || e.id,
          online: Boolean(e.status?.online),
          available: Boolean(e.status?.online),
          last_seen: e.status?.last_seen ?? null,
          diag_log: null,
        })),
      ]);
    }
    if (req.method === "GET" && path === "/allow-grants") {
      return respond(200, { items: [], next_cursor: null });
    }
    if (req.method === "GET" && path === "/lookup-provider-status") {
      return respond(200, { items: [], next_cursor: null });
    }
    const scopesOf = req.method === "GET" ? /^\/profiles\/([^/]+)\/lookup-scopes$/.exec(path) : null;
    if (scopesOf) {
      const pid = decodeURIComponent(scopesOf[1]!);
      type MockProfile = {
        id?: string;
        lookup_providers?: { provider?: string; timing?: string; include_bundles?: string[]; exclude_bundles?: string[] }[];
      };
      type MockProvider = {
        id?: string;
        scope?: { include_bundles?: string[]; exclude_bundles?: string[]; qtypes?: string[] };
      };
      const allProfiles = ((lookup("/profiles") as { items?: MockProfile[] } | undefined)?.items ?? []);
      const prof = allProfiles.find((p) => p.id === pid);
      if (prof) {
        const allProviders = ((lookup("/lookup-providers") as { items?: MockProvider[] } | undefined)?.items ?? []);
        const providerById = new Map(allProviders.map((p) => [p.id ?? "", p]));
        const items = (prof.lookup_providers ?? [])
          .filter((a): a is typeof a & { provider: string } => typeof a.provider === "string" && a.provider.length > 0)
          .map((att) => {
            const prov = providerById.get(att.provider);
            const attInc = att.include_bundles ?? [];
            const attExc = att.exclude_bundles ?? [];
            const shared = allProfiles
              .filter((other) => other.id && other.id !== pid && (other.lookup_providers ?? []).some((x) => x.provider === att.provider))
              .map((other) => other.id!);
            if (!prov) {
              return {
                provider: att.provider,
                timing: att.timing ?? "before_answer",
                exists: false,
                shared_profiles: shared,
                provider_exclude_bundles: [],
                attachment_include_bundles: attInc,
                attachment_exclude_bundles: attExc,
                effective_scope: null,
              };
            }
            const provInc = prov.scope?.include_bundles ?? [];
            const provExc = prov.scope?.exclude_bundles ?? [];
            const exclude_bundles = [...new Set([...provExc, ...attExc])];
            const include_all_of: { from: "provider" | "attachment"; bundles: string[] }[] = [];
            if (provInc.length > 0) include_all_of.push({ from: "provider", bundles: provInc });
            if (attInc.length > 0) include_all_of.push({ from: "attachment", bundles: attInc });
            const qtypes = prov.scope?.qtypes ?? ["A", "AAAA", "HTTPS", "CNAME"];
            return {
              provider: att.provider,
              timing: att.timing ?? "before_answer",
              exists: true,
              shared_profiles: shared,
              provider_exclude_bundles: provExc,
              attachment_include_bundles: attInc,
              attachment_exclude_bundles: attExc,
              effective_scope: { exclude_bundles, include_all_of, qtypes },
            };
          });
        return respond(200, { profile: pid, items });
      }
    }
    if (req.method === "GET" && path === "/coverage") {
      return respond(200, {
        query_logs: { retained_from: null, retention_s: 604800, sample_s: null },
        dnssec_results: { retained_from: null, retention_s: 604800, sample_s: null },
        metrics: { retained_from: null, retention_s: 2592000, sample_s: 300 },
        alerts: { retained_from: null, retention_s: null, sample_s: null },
      });
    }
    // A bundle's status for a bundle served here that no capture holds (compiler/api.rs
    // `BundleDetail`): the captured block bundle's, with its id, purpose and feeds, reaching no
    // edge and in no safety check.
    const statusOf = req.method === "GET" ? /^\/bundles\/([^/]+)\/status$/.exec(path) : null;
    if (statusOf) {
      const def = ((lookup("/bundles") as { items?: { id?: string; purpose?: string }[] } | undefined)?.items ?? []).find((b) => b.id === decodeURIComponent(statusOf[1]!));
      const base = fx["/bundles/block-common/status"] as Record<string, unknown>;
      if (def) return respond(200, { ...base, bundle: def.id, purpose: def.purpose ?? "block", edges: {}, safety_checks: [] });
    }
    // Core's catalogue of alert kinds, as a real core answered it (fixtures/alert-kinds.json).
    if (req.method === "GET" && path === "/alert-kinds") return respond(200, alertKinds);
    // A lookup provider's view (#12) by a core with the captured layers (test/lookup-core.ts):
    // a draft's, and a provider's that a test serves without one, stored with every field it
    // holds (core's adoption of a provider without a recorded intent, decision record 0220).
    const draft = /^\/lookup-modules\/([^/]+)\/resolve$/.exec(path);
    // Only the `dns` module's defaults are captured: another module is not answered.
    if (req.method === "POST" && draft?.[1] === "dns") return respond(200, resolveIntent({ ...(body as Record<string, unknown> | undefined), module: "dns" }));
    const resolvedOf = req.method === "GET" ? /^\/lookup-providers\/([^/]+)\/resolved$/.exec(path) : null;
    const adopted = resolvedOf ? lookup(`/lookup-providers/${resolvedOf[1]}`) : undefined;
    if (adopted && typeof adopted === "object") return respond(200, resolveIntent(adopted as Record<string, unknown>));
    // Upstreams and groups with live defaults (#12) by a core holding the upstreams and groups served
    // here (test/net-model.ts): a group's intent is its own upstreams (its preset's members left
    // out), an upstream's every field it holds; an owned member's view carries its `owner`.
    if (req.method === "POST" && path === "/upstream-drafts/resolve") return respond(200, viewOf("upstream", body));
    if (req.method === "POST" && path === "/upstream-group-drafts/resolve") return respond(200, viewOf("group", body));
    const netView = req.method === "GET" ? /^\/(upstreams|upstream-groups)\/([^/]+)\/resolved$/.exec(path) : null;
    if (netView) {
      const store = netStoreOf(lookup);
      const id = decodeURIComponent(netView[2]!);
      const v = netView[1] === "upstreams" ? store.upstreamView(id) : store.groupView(id);
      if (v) return respond(200, v);
    }
    // Feed providers and feeds with live defaults (#70) by a core with this release's layers
    // (test/feed-core.ts): a draft's view, and the view of one a test serves.
    if (req.method === "POST" && path === "/feed-drafts/resolve") return respond(200, feedIntentView((body as Record<string, unknown> | undefined) ?? {}));
    const providerDraft = req.method === "POST" ? /^\/download-modules\/([^/]+)\/resolve$/.exec(path) : null;
    if (providerDraft) return respond(200, providerIntentView({ ...(body as Record<string, unknown> | undefined), module: decodeURIComponent(providerDraft[1]!) }));
    const feedViewOf = req.method === "GET" ? /^\/(feeds|feed-providers)\/([^/]+)\/resolved$/.exec(path) : null;
    if (feedViewOf) {
      // The entity as a GET of it answers now (a route's, else the fixture's): its refusal is the view's too.
      const at = `/${feedViewOf[1]}/${feedViewOf[2]}`;
      const route = routes.find((r) => (r.method ?? "GET") === "GET" && (typeof r.path === "string" ? r.path === at : r.path.test(at)));
      let got: unknown = fx[at];
      if (route) got = typeof route.body === "function" ? await (route.body as (c: Call) => unknown)({ ...call, path: at }) : route.body;
      if (got === undefined && feedViewOf[1] === "feeds") got = ((lookup("/feeds") as { items?: { id?: string }[] } | undefined)?.items ?? []).find((f) => f.id === decodeURIComponent(feedViewOf[2]!));
      if (got === undefined && feedViewOf[1] === "feed-providers") got = ((lookup("/feed-providers") as { items?: { id?: string }[] } | undefined)?.items ?? []).find((p) => p.id === decodeURIComponent(feedViewOf[2]!));
      if (isReply(got)) return respond(got.status, got.body ?? {});
      if (route && (route.status ?? 200) >= 400) return respond(route.status ?? 200, got ?? {});
      if (got && typeof got === "object") return respond(200, feedViewOf[1] === "feeds" ? feedView(got as Record<string, unknown>) : providerView(got as Record<string, unknown>));
    }
    if (req.method === "GET" && path === "/sqs-queue-status") {
      const queues = (lookup("/sqs-queues") as { items?: { id?: string; name?: string }[] } | undefined)?.items ?? [];
      const items: unknown[] = [];
      for (const q of queues) {
        const id = q.id;
        if (!id) continue;
        const at = `/sqs-queues/${encodeURIComponent(id)}/status`;
        const route = routes.find((r) => (r.method ?? "GET") === "GET" && (typeof r.path === "string" ? r.path === at : r.path.test(at)));
        let st: unknown = fx[at];
        if (route && typeof route.body !== "function") st = route.body;
        if (isReply(st)) {
          if (st.status < 400 && st.body && typeof st.body === "object") items.push(st.body);
          continue;
        }
        if (route && (route.status ?? 200) >= 400) continue;
        if (st && typeof st === "object") {
          items.push(st);
        } else {
          items.push({
            queue: id,
            name: q.name ?? id,
            polled: false,
            subscribers: [],
            received: 0,
            matched: 0,
            unmatched: 0,
            unreadable: 0,
            last_unreadable: null,
            last_receive_at: null,
            last_message_at: null,
            last_error: null,
            last_error_at: null,
            receive_failing_since: null,
            delete_failing_since: null,
            alert: false,
            skipped_reason: null,
          });
        }
      }
      return respond(200, { items, next_cursor: null });
    }
    const discoveriesOf = req.method === "GET" ? /^\/feed-providers\/([^/]+)\/discoveries$/.exec(path) : null;
    if (discoveriesOf) {
      const pid = decodeURIComponent(discoveriesOf[1]!);
      const exists = ((lookup("/feed-providers") as { items?: { id?: string }[] } | undefined)?.items ?? []).some((p) => p.id === pid);
      if (exists) {
        return respond(200, {
          pending: [],
          skipped: { provider_cap: 0, install_limit: 0, pending: 0, cap: 50, limit: 100 },
          reviewed: 0,
        });
      }
    }
    // Profiles and edges with live defaults (#71) by a core with this release's layers
    // (test/local-core.ts): a draft's view, and the view of one a test serves.
    if (req.method === "POST" && path === "/profile-drafts/resolve") return respond(200, profileIntentView((body as Record<string, unknown> | undefined) ?? {}));
    if (req.method === "POST" && path === "/edge-drafts/resolve") {
      // The installation's retention as the settings served here hold it (the capture's otherwise).
      const retention = (lookup("/settings") as { settings?: { retention?: { short_term?: string } } } | undefined)?.settings?.retention?.short_term;
      return respond(200, edgeIntentView((body as Record<string, unknown> | undefined) ?? {}, retention === undefined ? undefined : edgeRetentionH(retention)));
    }
    const localViewOf = req.method === "GET" ? /^\/(profiles|edges)\/([^/]+)\/resolved$/.exec(path) : null;
    if (localViewOf) {
      // The entity as a GET of it answers now (a route's, else the fixture's): its refusal is the view's too.
      const at = `/${localViewOf[1]}/${localViewOf[2]}`;
      const route = routes.find((r) => (r.method ?? "GET") === "GET" && (typeof r.path === "string" ? r.path === at : r.path.test(at)));
      let got: unknown = fx[at];
      if (route) got = typeof route.body === "function" ? await (route.body as (c: Call) => unknown)({ ...call, path: at }) : route.body;
      if (got === undefined && localViewOf[1] === "edges") got = ((lookup("/edges") as { items?: { id?: string }[] } | undefined)?.items ?? []).find((e) => e.id === decodeURIComponent(localViewOf[2]!));
      if (got === undefined && localViewOf[1] === "profiles") got = ((lookup("/profiles") as { items?: { id?: string }[] } | undefined)?.items ?? []).find((e) => e.id === decodeURIComponent(localViewOf[2]!));
      if (isReply(got)) return respond(got.status, got.body ?? {});
      if (route && (route.status ?? 200) >= 400) return respond(route.status ?? 200, got ?? {});
      if (got && typeof got === "object") return respond(200, localViewOf[1] === "profiles" ? profileView(got as Record<string, unknown>) : edgeView(got as Record<string, unknown>));
    }
    const w5 = req.method === "GET" ? w5Get(path, url.searchParams) : undefined;
    if (w5 !== undefined) return respond(200, w5);
    if (req.method === "GET" && path === "/metrics") {
      return respond(200, {
        step_s: 300,
        series: [],
        range: {
          from: url.searchParams.get("from") ?? "2026-11-23T01:00:00Z",
          to: url.searchParams.get("to") ?? "2026-11-24T01:00:00Z",
          step_s: 300,
          retained_from: null,
          clipped: false,
          complete: true,
          incomplete_reason: null,
        },
      });
    }
    if (req.method === "GET" && path === "/queues") return respond(200, []);
    if (req.method === "GET" && path === "/coverage") {
      return respond(200, {
        query_logs: { retained_from: null, retention_s: 259200, sample_s: null },
        metrics: { retained_from: null, retention_s: 259200, sample_s: 30 },
        alerts: { retained_from: null, retention_s: null, sample_s: null },
        dnssec_results: { retained_from: null, retention_s: 259200, sample_s: null },
      });
    }
    if (req.method === "GET" && (path === "/unifi/clients" || path === "/unifi/devices")) {
      return respond(200, []);
    }
    // Every feed page and editor shows what uses the feed.
    if (req.method === "GET" && /^\/feeds\/[^/]+\/uses$/.test(path)) {
      return respond(200, { blocks: [], trials: [], allows: [], sent_to: [], kept_from: [], other_bundles: [] });
    }
    // The shell's startup reads: a signed-in browser and its local account preferences.
    if (req.method === "GET" && path === "/session") {
      return respond(200, { user: "admin", provider: "local", created_at: "2026-11-24T01:00:00.000000Z", expires_at: "2026-11-24T13:00:00.000000Z", idle_timeout_s: 3600, id: "c2Vzc2lvbi1BLWlkLTAwMQ" });
    }
    if (req.method === "GET" && path === "/account") {
      return respond(200, { user: "admin", provider: "local", initial_password: false, password_changed_at: "2026-11-24T01:00:00.000000Z", theme: null, compact_rows: false });
    }
    return respond(404, NO_ENDPOINT);
  });
  vi.stubGlobal("fetch", fetchMock);
  return { calls, fetchMock, fixtures: fx };
}

/**
 * `GET alerts` over these alerts as core answers it: its filters (`area`, `state`, `severity`,
 * `kind`, `edge`, `bundle`) applied, in one page. For a test whose point is what a tab or a filter
 * shows, so it need not repeat core's filtering.
 */
export function alertsRoute(alerts: readonly object[] | (() => readonly object[])): Route {
  return {
    method: "GET",
    path: "/alerts",
    body: (c: Call) => {
      const want = (k: string, v: unknown) => !c.query.get(k) || c.query.get(k) === v;
      const all = (typeof alerts === "function" ? alerts() : alerts) as Record<string, unknown>[];
      return { items: all.filter((a) => ["area", "state", "severity", "kind", "edge", "bundle"].every((k) => want(k, a[k]))), next_cursor: null };
    },
  };
}

/** The calls that change something: exclude GETs and a draft's view (#12, #70: a lookup provider's, an upstream's, a group's, a feed provider's, a feed's). */
export function mutations(calls: Call[]) {
  return calls.filter((c) => c.method !== "GET" && !(c.method === "POST" && (c.path === "/feed-drafts/resolve" || c.path === "/profile-drafts/resolve" || c.path === "/edge-drafts/resolve" || /^\/(lookup|download)-modules\/[^/]+\/resolve$/.test(c.path) || /^\/upstream(-group)?-drafts\/resolve$/.test(c.path))));
}

/**
 * The upstreams and groups a mock serves (its routes, else the captured ones) as core holds them:
 * stored upstreams (not a group's members) with every field they hold, and groups with their own
 * upstreams (the members their preset gives left out).
 */
function netStoreOf(lookup: (p: string) => unknown): NetStore {
  const items = (p: string) => ((lookup(p) as { items?: Record<string, unknown>[] } | undefined)?.items ?? []);
  const upstreams = items("/upstreams").filter((u) => !u.owner);
  const groups = items("/upstream-groups").map((g) => {
    const members = (g.members as string[] | undefined) ?? [];
    const rest = Object.fromEntries(Object.entries(g).filter(([k]) => k !== "members"));
    return { ...rest, upstreams: ((g.upstreams as string[] | undefined) ?? []).filter((u) => !members.includes(u)) };
  });
  return new NetStore(upstreams, groups);
}
