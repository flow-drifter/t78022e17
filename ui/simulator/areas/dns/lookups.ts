// The lookup providers: what each did, its self-tests, and the clearing of its verdicts.
import type { LookupProviderDef } from "../../../src/api/types";
import { secretsIn } from "../../references";
import w5 from "../../../src/test/fixtures/w5.json";
import { isPlain } from "../../../src/test/layers";
import type { Core } from "../../core";
import { entityRoutes } from "../../entities";
import { random, seedOf } from "../../ids";
import { lookupView } from "../../lookup-view";
import { pageOf } from "../../paging";
import { found, invalid, Refusal, type Routes, type Schemas } from "../../routes";
import { HOUR, iso, MINUTE, SECOND } from "../../time";
import { LOOKUP } from "../../world";
import { branchLookup } from "./samples";
import { warnings } from "./servers";

type State = Schemas["LookupClientState"];
type SelfTest = Schemas["SelfTestView"];
interface Trouble {
  state: Exclude<State, "active">;
  /** When Core asks the provider again; null for what only a change of its settings ends. */
  retryAt: number | null;
}
type Flush = Schemas["LookupFlushRecord"] & {
  /** The gateways that haven't confirmed it. */
  waiting: Set<string>;
};

const CONFIRM_MS = 4 * SECOND;
/** A plugin names its self-test itself. */
const PLUGIN_TEST = { name: "listed.reputation.example", expect: "block", cron: "0 * * * *" };

function omit<T extends object, K extends keyof T>(from: T, keys: readonly K[]): Omit<T, K> {
  const out = { ...from };
  for (const key of keys) Reflect.deleteProperty(out, key);
  return out;
}

const isBuiltIn = (module: string | undefined) => module === "dns" || module === "http_json";

function testOf(provider: LookupProviderDef): { name: string; expect: string; cron: string } | null {
  if (!isBuiltIn(provider.module)) return PLUGIN_TEST;
  const test: unknown = isPlain(provider.config) ? provider.config.self_test : undefined;
  return isPlain(test) ? { name: String(test.name), expect: String(test.expect), cron: String(test.cron) } : null;
}

/** The gateways that ask a provider themselves: all, once a profile waits for its verdict. */
export function askingEdges(core: Core, provider: string): string[] {
  const waited = core.config.profiles.list().some((p) => p.lookup_providers?.some((l) => l.provider === provider && l.timing !== "after_answer"));
  return waited ? core.config.edges.ids() : [];
}

export class LookupStates {
  readonly #core: Core;
  readonly #generations = new Map<string, string>();
  readonly #flushes = new Map<string, Flush[]>();
  readonly #tests = new Map<string, SelfTest>();
  readonly #troubles = new Map<string, Trouble>();
  #count = 0;

  constructor(core: Core) {
    this.#core = core;
    const at = core.startedAt;
    if (core.sample === "new") return;
    this.#troubles.set(LOOKUP.reputation, { state: "rate_limited", retryAt: at + 12 * MINUTE });
    this.#record(LOOKUP.quad9, { scope: "all", edge: null, request_id: null, requested_at: iso(at - 26 * HOUR), confirmed: true, confirmed_at: iso(at - 26 * HOUR + CONFIRM_MS) });
    if (core.sample !== "full") return;
    this.#troubles.set(branchLookup(1), { state: "refused", retryAt: at + 4 * MINUTE });
    this.#troubles.set(branchLookup(2), { state: "breaker_open", retryAt: at + 25 * SECOND });
    this.#troubles.set(branchLookup(3), { state: "invalid_credentials", retryAt: null });
  }

  /** What keeps a provider from answering, if anything does. */
  troubleOf(provider: string): Trouble | undefined {
    return this.#troubles.get(provider);
  }

  generationOf(provider: string): string {
    return this.#generations.get(provider) ?? random(`generation:${provider}`, 16);
  }

  flushesOf(provider: string): readonly Flush[] {
    return this.#flushes.get(provider) ?? [];
  }

  #record(provider: string, record: Omit<Flush, "id" | "cache_generation" | "waiting">, waiting: string[] = []): Flush {
    this.#count += 1;
    const flush: Flush = { id: this.#count, cache_generation: this.generationOf(provider), waiting: new Set(waiting), ...record };
    this.#flushes.set(provider, [flush, ...this.flushesOf(provider)].slice(0, 20));
    return flush;
  }

  #confirm(flush: Flush, edge: string) {
    if (!flush.waiting.delete(edge)) return;
    if (flush.waiting.size === 0) Object.assign(flush, { confirmed: true, confirmed_at: iso(this.#core.now()) });
    this.#core.emit({ type: "edge_status", data: { edge, event: "heartbeat" } });
  }

  #request(provider: string, scope: "all" | "edge", edges: string[], requestId: string | null) {
    const core = this.#core;
    const now = iso(core.now());
    const confirmed = edges.length === 0;
    const flush = this.#record(
      provider,
      { scope, edge: scope === "edge" ? edges[0] : null, request_id: requestId, requested_at: now, confirmed, confirmed_at: confirmed ? now : null },
      edges,
    );
    for (const edge of edges) if (core.gatewayOnline(edge)) core.after(CONFIRM_MS, () => this.#confirm(flush, edge));
  }

  /** Forgets the verdicts of a provider everywhere. */
  flush(provider: string): Schemas["LookupFlushed"] {
    const edges = askingEdges(this.#core, provider);
    this.#generations.set(provider, random(`generation:${provider}:${this.#count}`, 16));
    this.#request(provider, "all", edges, null);
    return { provider, cache_generation: this.generationOf(provider), confirmed: edges.length === 0, pending_edges: edges };
  }

  /** A gateway was asked to forget its own verdicts of a provider (`POST /edges/{id}/flush`). */
  flushOnEdge(edge: string, provider: string, requestId: string) {
    this.#request(provider, "edge", [edge], requestId);
  }

  isPending(provider: string, edge: string): boolean {
    return this.flushesOf(provider).some((f) => f.waiting.has(edge));
  }

  /** The last self-test, which runs every hour. */
  testOf(provider: LookupProviderDef): SelfTest | null {
    const id = provider.id ?? "";
    const own = this.#tests.get(id);
    const { now, areas } = { now: this.#core.now(), areas: this.#core.areas };
    const hour = Math.floor(now / HOUR) * HOUR;
    if (!areas.dns.known.has(id) || (own && Date.parse(own.at) >= hour)) return own ?? null;
    return this.#judge(provider, hour, "schedule");
  }

  #judge(provider: LookupProviderDef, at: number, trigger: string): SelfTest | null {
    const test = testOf(provider);
    if (!test) return null;
    const common = { at: iso(at), name: test.name, expect: test.expect, next_at: iso(Math.floor(at / HOUR) * HOUR + HOUR), trigger };
    const trouble = this.troubleOf(provider.id ?? "");
    if (!trouble) {
      const detail = provider.module === "dns" ? { answers: [], cname: [], ede: [{ code: 17 }], rcode: "NXDOMAIN", soa: false, transport: "dot" } : null;
      return { ...common, result: "pass", verdict: test.expect, reason: test.expect === "block" ? "Filtered (EDE 17)" : null, detail, state: "ok" };
    }
    const why = {
      rate_limited: "the provider limits the rate of requests",
      refused: "the provider refused the request",
      breaker_open: "the call timed out",
      invalid_credentials: "HTTP 401: the provider rejected the credentials",
    }[trouble.state];
    const result = trouble.state === "rate_limited" ? "inconclusive" : "error";
    return { ...common, result, verdict: null, why, state: result === "error" ? "failing" : "ok" };
  }

  /** Tests a provider now. One whose pause is over answers again. */
  test(provider: LookupProviderDef): SelfTest {
    const id = provider.id ?? "";
    const now = this.#core.now();
    const retryAt = this.troubleOf(id)?.retryAt;
    if (typeof retryAt === "number" && retryAt <= now) this.recovered(id);
    const result = this.#judge(provider, now, "manual");
    if (!result) throw new Refusal(422, "invalid", "this provider's module names no self-test for its config");
    this.#tests.set(id, result);
    return result;
  }

  recovered(provider: string) {
    if (!this.#troubles.delete(provider)) return;
    this.#core.areas.alerts.clear(`lookup_provider_down:${provider}`);
  }

  forget(provider: string) {
    for (const map of [this.#generations, this.#flushes, this.#tests, this.#troubles]) map.delete(provider);
  }
}

/** The figures of one place that asks a provider, which grow while the page is open. */
function instanceOf(core: Core, provider: LookupProviderDef, where: string): Schemas["LookupInstance"] {
  const id = provider.id ?? "";
  const { lookups, known } = core.areas.dns;
  const online = where === "core" || core.gatewayOnline(where);
  const reported = where === "core" ? core.now() : (core.lastSeen(where) ?? core.startedAt);
  const trouble = where === "core" ? lookups.troubleOf(id) : undefined;
  const past = known.has(id) ? 150 + (seedOf(`calls:${id}:${where}`) % 600) : 0;
  const misses = past + (trouble || past === 0 ? 0 : Math.max(0, Math.floor((reported - core.startedAt) / (20 * SECOND))));
  const failed = (state: State, n: number) => (trouble?.state === state ? n : 0);
  const timeouts = failed("breaker_open", 7) + Math.floor(past / 900);
  const [rejected, refused, auth_errors] = [failed("rate_limited", 14), failed("refused", 9), failed("invalid_credentials", 5)];
  return {
    where,
    online,
    calls: misses,
    errors: timeouts + auth_errors + refused,
    timeouts,
    rejected,
    refused,
    auth_errors,
    paused: trouble ? 31 : 0,
    breaker_open: trouble?.state === "breaker_open",
    in_flight: where === "core" && past > 0 && !trouble ? 1 : 0,
    reported_at: iso(reported),
    state: trouble?.state ?? "active",
    retry_at: trouble?.retryAt && trouble.retryAt > core.now() ? iso(trouble.retryAt) : null,
    cache_hits: misses * 4,
    set_hits: where === "core" ? 0 : Math.floor(misses / 9),
    cache_misses: misses,
    cache_generation: lookups.generationOf(id),
    flush_state: lookups.isPending(id, where) ? "pending" : "confirmed",
  };
}

function alertsOf(core: Core, provider: string): Schemas["LookupOpenAlert"][] {
  return core.areas.alerts.all()
    .filter((a) => a.state === "open" && a.type === "operational" && isPlain(a.details) && a.details.provider === provider)
    .map(({ id, kind, severity, title }) => ({ id, kind, severity, title }));
}

/** Whether Core asks the provider itself: a plugin that can't run isn't asked. */
const coreAsks = (core: Core, { module }: LookupProviderDef) => isBuiltIn(module) || !core.areas.system.pluginStore.get(module ?? "")?.waiting;

function statusOf(core: Core, provider: LookupProviderDef): Schemas["LookupProviderStatus"] {
  const id = provider.id ?? "";
  const { lookups } = core.areas.dns;
  const onCore = instanceOf(core, provider, "core");
  const instances = [...(coreAsks(core, provider) ? [onCore] : []), ...askingEdges(core, id).map((edge) => instanceOf(core, provider, edge))];
  const flushes = lookups.flushesOf(id).map((f) => omit(f, ["waiting"]));
  const alerts = alertsOf(core, id);
  const queue = lookups.troubleOf(id) ? 12 : 0;
  // What was forgotten has to be asked for again.
  const flushed = lookups.flushesOf(id).some((f) => f.scope === "all" && Date.parse(f.requested_at) >= core.startedAt);
  return {
    provider: id,
    module: provider.module ?? "",
    cache_generation: lookups.generationOf(id),
    state: onCore.state,
    breaker: onCore.breaker_open ? "open" : "closed",
    paused_until: onCore.retry_at,
    retry_at: onCore.retry_at,
    calls: onCore.calls,
    errors: onCore.errors,
    timeouts: onCore.timeouts,
    rejected: onCore.rejected,
    refused: onCore.refused,
    auth_errors: onCore.auth_errors,
    cache_hits: onCore.cache_hits,
    cache_misses: onCore.cache_misses,
    error_rate: onCore.calls > 0 ? onCore.errors / onCore.calls : null,
    latency_ms: onCore.calls > 0 ? { p50: 14.3, p99: 61.8 } : null,
    queue,
    queue_by_reason: queue > 0 ? { retry: 9, recheck: 3 } : {},
    verdicts: flushed ? 0 : Math.floor(onCore.calls * 0.7),
    tombstones: 0,
    blocks: flushed ? 0 : Math.floor(onCore.calls / 40),
    verdict_set: null,
    last_self_test: lookups.testOf(provider),
    self_test: testOf(provider),
    limits: { burst: 300, max_inflight: 64, rps: 50, ...provider.limits },
    instances,
    open_alert_id: alerts[0]?.id ?? null,
    open_alerts: alerts,
    flush_state: flushes.every((f) => f.confirmed) ? "confirmed" : "pending",
    flush_history: flushes,
  };
}

function summaryOf(core: Core, provider: LookupProviderDef): Schemas["LookupProviderStatusSummary"] {
  const s = statusOf(core, provider);
  const edges = s.instances.filter((i) => i.where !== "core");
  const online = edges.filter((i) => i.online).length;
  const { breaker, calls, error_rate, errors, flush_state, last_self_test, latency_ms, module, open_alert_id, paused_until, queue, retry_at, state, verdicts, blocks } = s;
  return {
    provider: s.provider, breaker, calls, error_rate, errors, flush_state, last_self_test, latency_ms, module, open_alert_id, paused_until, queue, retry_at, state, verdicts, blocks,
    core_active: s.instances.length > edges.length,
    edge_calls: edges.reduce((n, i) => n + i.calls, 0),
    edge_errors: edges.reduce((n, i) => n + i.errors, 0),
    online_edges: online,
    offline_edges: edges.length - online,
    open_alert_count: s.open_alerts.length,
    sync_attached: edges.length > 0,
  };
}

type Refuse = (field: string, message: string, code?: string) => Refusal;

function checkHttpJson(config: Record<string, unknown>, refuse: Refuse) {
  if (!/^https:\/\/[^/{]+\/.*\{domain\}/.test(String(config.url))) throw refuse("config.url", "an https:// URL with {domain} after the host");
  const verdict = isPlain(config.verdict) ? config.verdict : {};
  if (!(typeof verdict.path === "string" && verdict.path.startsWith("$"))) throw refuse("config.verdict.path", "a JSONPath query, such as $.risk_score");
  if (!verdict.block_if && !verdict.clean_if) throw refuse("config.verdict", "set block_if, clean_if or both");
}

function checkConfig(core: Core, provider: LookupProviderDef) {
  const refuse: Refuse = (field, message, code) => invalid("lookup_provider", provider.id ?? "", field, message, code);
  const config: Record<string, unknown> = isPlain(provider.config) ? provider.config : {};
  if (provider.module === "dns") {
    const servers = config.servers;
    const group = isPlain(servers) ? String(servers.group) : "";
    if (!Array.isArray(servers) && !core.config["upstream-groups"].has(group)) throw refuse("config.servers", "choose an upstream group", "unknown_upstream_group");
  }
  if (provider.module === "http_json") checkHttpJson(config, refuse);
  const missing = secretsIn(config).find((name) => !core.areas.system.hasSecret(name));
  if (missing) throw refuse("config", `secret "${missing}" doesn't exist`, "unknown_secret");
}

function checkProvider(core: Core, next: LookupProviderDef): LookupProviderDef {
  const id = next.id ?? "";
  const module = next.module ?? "";
  // Only Core writes these two.
  const intent = omit(next, ["cache_generation", "last_self_test"]);
  const plugin = core.areas.system.pluginStore.get(module);
  if (!isBuiltIn(module) && plugin?.kind !== "lookup") throw invalid("lookup_provider", id, "module", `there is no lookup module "${module}"`, "unknown_module");
  if (plugin?.waiting) throw new Refusal(409, "plugin_waits", plugin.waiting);
  const view = lookupView({ ...intent });
  if (view.preset_problem) throw invalid("lookup_provider", id, "preset", view.preset_problem, "bad_preset");
  checkConfig(core, view.effective as LookupProviderDef);
  return intent;
}

const ownFields = (core: Core, provider: LookupProviderDef) => ({
  cache_generation: core.areas.dns.lookups.generationOf(provider.id ?? ""),
  last_self_test: core.areas.dns.lookups.testOf(provider),
});

const entities = entityRoutes("lookup-providers", {
  check: checkProvider,
  // New settings are tried at once.
  saved: (core, next) => {
    core.areas.dns.lookups.recovered(next.id ?? "");
    return undefined;
  },
  deleted: (core, gone) => {
    core.areas.dns.lookups.forget(gone.id ?? "");
    return undefined;
  },
  shown: (core, provider) => ({ ...provider, ...ownFields(core, provider) }),
  outcome: warnings,
});

const provider = (core: Core, id: string) => found(core.config["lookup-providers"].get(id), "lookup provider");

function resolved(core: Core, id: string): Schemas["View"] {
  const view = found(core.config["lookup-providers"].view(id), "lookup provider");
  const own = ownFields(core, provider(core, id));
  return { ...view, stored: { ...view.stored as object, ...own }, effective: { ...view.effective as object, ...own } };
}

function modules(core: Core): Schemas["LookupModuleInfoList"] {
  const plugins = core.areas.system.plugins().filter((p) => p.kind === "lookup" && !p.removed);
  return [
    ...w5["/lookup-modules"],
    ...plugins.map(({ module, name, off, waiting }) => ({ id: module, name, off, waiting, plugin: true, presets: [], config_schema: core.areas.system.pluginStore.schema(module) })),
  ];
}

export const lookupRoutes = {
  ...entities,
  "PUT /lookup-providers/{id}": (core, call) => {
    const answer = entities["PUT /lookup-providers/{id}"](core, call);
    if (call.query.clear_cached_verdicts !== "true") return answer;
    core.areas.dns.lookups.flush(call.path.id);
    return Object.assign(answer, { entity: entities["GET /lookup-providers/{id}"](core, { path: call.path, now: call.now, query: undefined, body: undefined }) });
  },
  "GET /lookup-providers/{id}/resolved": (core, { path }) => resolved(core, path.id),
  "GET /lookup-providers/{id}/status": (core, { path }) => statusOf(core, provider(core, path.id)),
  "POST /lookup-providers/{id}/test": (core, { path }) => core.areas.dns.lookups.test(provider(core, path.id)),
  "POST /lookup-providers/{id}/flush": (core, { path }) => core.areas.dns.lookups.flush(provider(core, path.id).id ?? path.id),
  "GET /lookup-provider-status": (core, { query }) => pageOf(core.config["lookup-providers"].list().map((p) => summaryOf(core, p)), query, (s) => s.provider),
  "GET /lookup-modules": (core) => modules(core),
  "POST /lookup-modules/{module}/resolve": (core, { path, body }) => {
    found(modules(core).find((m) => m.id === path.module), "lookup module");
    return core.config["lookup-providers"].draft({ ...body, module: path.module });
  },
} satisfies Partial<Routes>;
