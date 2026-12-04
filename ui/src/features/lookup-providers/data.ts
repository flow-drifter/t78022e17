// What the lookup-provider pages read and work out beyond the provider's definition: the lookup
// modules and their presets, the provider's status on core, which profiles ask it and when.
import { useQuery } from "@tanstack/react-query";
import { ApiError } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import type { ChartLine, LookupModuleInfo, LookupProviderDef, ProfileDef, SelfTestView } from "@/api/types";
import type { DerivedLine } from "@/components/charts/series";
import type { Tone } from "@/components/patterns/status";
import { collectWarnings, type SchemaRoot } from "@/lib/schema";

export type LookupModule = LookupModuleInfo;

/** The key a lookup provider's saved change is followed under on its way to the edges. */
export const lookupFollowKey = (id: string) => `lookup-provider:${id}`;

/** `lookup-modules` (api.md §7): each lookup module with its Config schema and presets. */
export function useLookupModules() {
  return useQuery({ queryKey: ["lookup-modules"], queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/lookup-modules", { signal })), staleTime: Infinity });
}

/** `POST lookup-modules/{module}/presets/{preset}`: the preset's config from its parameters; changes nothing. */
export function buildPreset(module: string, preset: string, params: unknown) {
  return unwrap(client.POST("/api/ui/v1/lookup-modules/{module}/presets/{preset}", { params: { path: { module, preset } }, body: (params ?? {}) as Record<string, never> }));
}

/** A provider's status on core. A provider just created can be missing from core's lookup runtime for a moment (404): retried. */
export function useLookupStatus(id: string, enabled = true) {
  return useQuery({
    queryKey: ["lookup-status", id],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/lookup-providers/{id}/status", { params: { path: { id } }, signal })),
    enabled,
    refetchInterval: 30_000,
    retry: 3,
  });
}

/** What the module warns about in this provider's settings (plain DNS is unencrypted: providers.md §5). */
export function providerWarnings(p: LookupProviderDef, modules: LookupModule[]): string[] {
  const m = modules.find((x) => x.id === p.module);
  if (m) return collectWarnings(m.config_schema as SchemaRoot, p.config, m.config_schema as SchemaRoot);
  const t = (p.config as { transport?: unknown } | undefined)?.transport;
  return t === "udp" || t === "tcp" ? ["Plain DNS is unencrypted."] : [];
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
