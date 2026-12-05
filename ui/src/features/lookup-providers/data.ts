// What the lookup-provider pages read and work out beyond the provider's definition: the lookup
// modules and their presets, the provider's status on core, which profiles ask it and when.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { updateEntity } from "@/api/entities";
import { ApiError, StaleEntity } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { entityWrite, qk } from "@/api/queries";
import type { ChartLine, LookupModuleInfo, LookupProviderDef, ProfileDef, ResolvedView, SelfTestView, UpstreamDef, UpstreamGroupDef } from "@/api/types";
import type { DerivedLine } from "@/components/charts/series";
import type { Tone } from "@/components/patterns/status";
import { collectWarnings, deref, type SchemaObject, type SchemaRoot } from "@/lib/schema";
import { LOOKUP_LAYERS, isPlain, sameJson, storedIntent } from "@/features/lists/inherit";
import { groupTransport, lookupGroupOf } from "@/features/network/references";

export type LookupModule = LookupModuleInfo;

/** The key a lookup provider's saved change is followed under on its way to the edges. */
export const lookupFollowKey = (id: string) => `lookup-provider:${id}`;

/** `lookup-modules` (api.md §7): each lookup module with its Config schema and presets. */
export function useLookupModules() {
  return useQuery({ queryKey: ["lookup-modules"], queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/lookup-modules", { signal })), staleTime: Infinity });
}

/** A provider's status on core. A provider just created can be missing from core's lookup runtime for a moment (404): retried. */
export function useLookupStatus(id: string) {
  return useQuery({
    queryKey: ["lookup-status", id],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/lookup-providers/{id}/status", { params: { path: { id } }, signal })),
    refetchInterval: 30_000,
    retry: 3,
  });
}

/** The words a module gives for plain DNS: its `transport` field's warning (providers.md §5 `dns` "Plain DNS"). */
export function plainDnsWarning(m: LookupModule | undefined): string {
  const schema = m?.config_schema as SchemaRoot | undefined;
  const transport = schema ? deref((schema as SchemaObject).properties?.transport, schema) : undefined;
  const w = transport?.["x-picket-warning"];
  return w && typeof w === "object" && typeof w.text === "string" ? w.text : "Plain DNS is unencrypted.";
}

/** The upstream groups and upstreams, where a provider's servers may come from a group (#11). */
export interface Network {
  groups?: UpstreamGroupDef[];
  upstreams?: UpstreamDef[];
}

/**
 * What the module warns about in this provider's settings (plain DNS is unencrypted: providers.md
 * §5). With its servers from a shared upstream group, `transport` doesn't apply: the group's
 * members keep their own protocols, and a plain group gets the plain-DNS warning (#11).
 */
export function providerWarnings(p: LookupProviderDef, modules: LookupModule[], net: Network = {}): string[] {
  const m = modules.find((x) => x.id === p.module);
  const group = lookupGroupOf(p);
  const config = isPlain(p.config) ? p.config : {};
  const own = group === null ? config : Object.fromEntries(Object.entries(config).filter(([k]) => k !== "transport"));
  const out = m ? collectWarnings(m.config_schema as SchemaRoot, own, m.config_schema as SchemaRoot) : [];
  if (!m && group === null && (config.transport === "udp" || config.transport === "tcp")) out.push("Plain DNS is unencrypted.");
  if (group !== null) {
    const ids = net.groups?.find((g) => g.id === group)?.upstreams;
    if (ids && net.upstreams && groupTransport(ids, net.upstreams) === "plain") out.push(plainDnsWarning(m));
  }
  return [...new Set(out)];
}

/** The key of a provider's resolved view: under its entity's, so whatever reads the entity again reads it too. */
export const resolvedKey = (id: string) => [...qk.entity("lookup-providers", id), "resolved"] as const;

/** `GET lookup-providers/{id}/resolved` (#12, A-11): its intent, what it inherits, what it runs with, and where each field comes from. */
export function getResolved(id: string, signal?: AbortSignal): Promise<ResolvedView> {
  return unwrap(client.GET("/api/ui/v1/lookup-providers/{id}/resolved", { params: { path: { id } }, signal }));
}

export function useResolvedProvider(id: string) {
  return useQuery({ queryKey: resolvedKey(id), queryFn: ({ signal }) => getResolved(id, signal) });
}

/** `POST lookup-modules/{module}/resolve`: the same view for a draft of that module (its managed fields and overrides); changes nothing. */
export function resolveDraft(draft: Record<string, unknown>): Promise<ResolvedView> {
  const { module, ...rest } = draft;
  return unwrap(client.POST("/api/ui/v1/lookup-modules/{module}/resolve", { params: { path: { module: typeof module === "string" ? module : "" } }, body: rest as Record<string, never> }));
}

/** What a new provider inherits from its module and the preset it names, as core resolves it. */
export function useDraftResolved(module: string | undefined, preset: unknown) {
  return useQuery({
    queryKey: ["lookup-resolve", module ?? "", preset ?? null],
    queryFn: () => resolveDraft({ module, preset: preset ?? null }),
    enabled: !!module,
    placeholderData: keepPreviousData,
    retry: false,
  });
}

/**
 * Takes out every connection setting the provider sets itself, so its connection follows its
 * preset (#12): read in the provider's write queue from its stored intent, and saved without
 * `config`, except the upstream group a `dns` provider names (its servers are always its own:
 * `servers_group_only`). Nothing else it sets changes.
 */
export function resetConnection(id: string) {
  return entityWrite("lookup-providers", id, async () => {
    const view = await getResolved(id);
    const body = storedIntent(view.stored, LOOKUP_LAYERS);
    const config = isPlain(body.config) ? body.config : {};
    if (isPlain(config.servers)) body.config = { servers: config.servers };
    else Reflect.deleteProperty(body, "config");
    // As a save does: another session's change since the read is never written over.
    const now = await getResolved(id);
    if (!sameJson(storedIntent(now.stored, LOOKUP_LAYERS), storedIntent(view.stored, LOOKUP_LAYERS))) throw new StaleEntity(now.effective);
    return updateEntity("lookup-providers", id, body as LookupProviderDef);
  });
}

/**
 * Test now's `409` (lookups/api.rs `test_now`): core tests the provider as saved, once its lookup
 * runtime has loaded that config, and answers `409` ("provider is being reloaded") when it hasn't
 * within a short wait: right after a save, or a reload that failed. Nothing ran; trying again
 * shortly is the remedy.
 */
export function isReloading(e: unknown): boolean {
  return e instanceof ApiError && e.status === 409;
}

/** Core's own lookup series carry the provider as a label (metrics/mod.rs CORE_SERIES): one provider's lines. */
export function forProvider(id: string) {
  return (lines: ChartLine[]) => lines.filter((l) => l.labels.provider === id);
}

/** Hits over hits and misses, per edge, as a line derived from the two. */
export function hitRatio(hits: string, misses: string) {
  return (lines: ChartLine[]): ChartLine[] => {
    const out: DerivedLine[] = [];
    const byEdge = new Map<string, { h?: ChartLine; m?: ChartLine }>();
    for (const l of lines) {
      const e = byEdge.get(l.edge ?? "") ?? {};
      if (l.name === hits) e.h = l;
      if (l.name === misses) e.m = l;
      byEdge.set(l.edge ?? "", e);
    }
    for (const [, { h, m }] of byEdge) {
      if (!h || !m) continue;
      const mm = new Map(m.points.map(([t, v]) => [t, v]));
      out.push({
        ...h,
        name: "hit ratio",
        sources: [h.name, m.name],
        points: h.points.map(([t, v]) => {
          const miss = mm.get(t);
          if (v === null || miss === null || miss === undefined) return [t, null];
          const total = v + miss;
          return [t, total > 0 ? v / total : null];
        }),
      });
    }
    return out;
  };
}

/** A self-test's result as core holds it, when it holds one. */
export function selfTestOf(value: unknown): Partial<SelfTestView> | null {
  return value && typeof value === "object" ? value : null;
}

export const SELF_TEST_TONE: Record<string, Tone> = { pass: "ok", wrong: "critical", error: "critical", inconclusive: "attention" };

/** How a profile asks a provider: before answering (the reply can change) or after (it can only alert). */
export interface LookupUse {
  profile: ProfileDef;
  timing: "before_answer" | "after_answer";
}

/** The profiles that have the provider attached, with when each asks it. */
export function profilesAsking(provider: string, profiles: ProfileDef[]): LookupUse[] {
  const out: LookupUse[] = [];
  for (const p of profiles) for (const a of p.lookup_providers ?? []) if (a.provider === provider) out.push({ profile: p, timing: a.timing === "after_answer" ? "after_answer" : "before_answer" });
  return out;
}

/** A verdict is kept at most this long (core refuses more). */
export const MAX_TTL_S = 30 * 86400;
