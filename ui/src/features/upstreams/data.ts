// What the upstream and group pages read beyond the entities (#12, decision record 0220 "Upstreams
// and groups"): the presets, an entity's view (`/resolved`), a draft's view, and what a group's
// preset members are (slot, address, transport, TLS name).
import { keepPreviousData, useQuery, useQueries } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import { qk } from "@/api/queries";
import type { ResolvedView, UpstreamDef } from "@/api/types";
import { isPlain, presetRefOf, sameJson, type PresetRef } from "@/features/lists/inherit";
import type { PresetInfo } from "@/features/lists/live";

/** `GET upstream-presets`: each with a sentence of what it is. */
export function useUpstreamPresets() {
  return useQuery({ queryKey: ["upstream-presets"], queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/upstream-presets", { signal })).then((l) => l.map(withHelp("upstream"))), staleTime: Infinity });
}

/** `GET upstream-group-presets`. */
export function useGroupPresets() {
  return useQuery({ queryKey: ["upstream-group-presets"], queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/upstream-group-presets", { signal })).then((l) => l.map(withHelp("group"))), staleTime: Infinity });
}

/** What each service's preset is, in a sentence (the API gives a title only). */
const HELP: Record<"upstream" | "group", Record<string, string>> = {
  group: {
    quad9: "Quad9's four resolvers (9.9.9.9, 149.112.112.112 and two IPv6 addresses). Quad9 refuses names of known malware and phishing sites.",
    nextdns: "Your NextDNS profile's four resolvers, with the filtering you set up at NextDNS.",
    cloudflare: "1.1.1.1 and 1.0.0.1 over IPv4 and IPv6, by DNS over TLS, and DNS over HTTPS to 1.1.1.1. No filtering.",
  },
  upstream: {
    quad9: "One of Quad9's resolver addresses, over DNS over TLS or DNS over HTTPS.",
    nextdns: "One of your NextDNS profile's resolver addresses.",
    cloudflare: "One of Cloudflare's resolver addresses (1.1.1.1, 1.0.0.1 or IPv6).",
  },
};

const withHelp =
  (kind: "upstream" | "group") =>
  (p: { id: string; title: string; params_schema: unknown }): PresetInfo => ({ ...p, help: HELP[kind][p.id] });

export const upstreamResolvedKey = (id: string) => [...qk.entity("upstreams", id), "resolved"] as const;
export const groupResolvedKey = (id: string) => [...qk.entity("upstream-groups", id), "resolved"] as const;

/** `GET upstreams/{id}/resolved`: its intent, what it inherits, what it runs with, where each field comes from. */
export function getUpstreamResolved(id: string, signal?: AbortSignal): Promise<ResolvedView> {
  return unwrap(client.GET("/api/ui/v1/upstreams/{id}/resolved", { params: { path: { id } }, signal }));
}

/** `GET upstream-groups/{id}/resolved`: the same, with its preset's members (`effective.members`). */
export function getGroupResolved(id: string, signal?: AbortSignal): Promise<ResolvedView> {
  return unwrap(client.GET("/api/ui/v1/upstream-groups/{id}/resolved", { params: { path: { id } }, signal }));
}

export function useUpstreamResolved(id: string) {
  return useQuery({ queryKey: upstreamResolvedKey(id), queryFn: ({ signal }) => getUpstreamResolved(id, signal) });
}

export function useGroupResolved(id: string) {
  return useQuery({ queryKey: groupResolvedKey(id), queryFn: ({ signal }) => getGroupResolved(id, signal) });
}

/** `POST upstream-drafts/resolve`: a draft upstream's view (its managed fields and overrides); changes nothing. */
export function resolveUpstreamDraft(draft: Record<string, unknown>): Promise<ResolvedView> {
  return unwrap(client.POST("/api/ui/v1/upstream-drafts/resolve", { body: draft }));
}

/** `POST upstream-group-drafts/resolve`: a draft group's view, with the members its preset would give. */
export function resolveGroupDraft(draft: Record<string, unknown>): Promise<ResolvedView> {
  return unwrap(client.POST("/api/ui/v1/upstream-group-drafts/resolve", { body: draft }));
}

/** A draft's view while the draft is being edited (its preset chosen): the previous answer is kept while the next is read. */
export function useDraftView(kind: "upstream" | "group", draft: Record<string, unknown> | null) {
  return useQuery({
    queryKey: [kind === "upstream" ? "upstream-draft" : "upstream-group-draft", draft],
    queryFn: () => (kind === "upstream" ? resolveUpstreamDraft(draft ?? {}) : resolveGroupDraft(draft ?? {})),
    enabled: draft !== null,
    placeholderData: keepPreviousData,
    retry: false,
  });
}

/** The separator of an owned member's id (`<group>--<slot>`); core keeps it out of every other id. */
export const OWNED_SEP = "--";

/** A member's slot, from its id and its group's. */
export const slotOf = (group: string, member: string) => (member.startsWith(`${group}${OWNED_SEP}`) ? member.slice(group.length + OWNED_SEP.length) : member);

/** The longest id of a group that names a preset: its members' ids (`<group>--<slot>`) must fit 64 bytes. */
export const MAX_PRESET_GROUP_ID = 64 - OWNED_SEP.length - 8;

/** The group a view or a definition names as its owner (an owned member), or null. */
export const ownerOf = (v: unknown): string | null => (isPlain(v) && typeof v.owner === "string" && v.owner ? v.owner : null);

/** The group preset's members, by slot, as preset references of the upstream presets (core's convention: `v4a`, or `dot-v4a` with the transport first). */
export function memberPreset(group: PresetRef, slot: string): PresetRef | null {
  const m = /^(?:(dot|doh)-)?(v4a|v4b|v6a|v6b)$/.exec(slot);
  if (!m) return null;
  const params = isPlain(group.params) ? group.params : {};
  const transport = m[1] ?? (typeof params.transport === "string" ? params.transport : "dot");
  return { id: group.id, params: { transport, address: m[2], ...(typeof params.profile === "string" ? { profile: params.profile } : {}) } };
}

/** One member a group's preset gives it: its slot and id, what it is (when known), and whether the group leaves it out. */
export interface PresetMember {
  id: string;
  slot: string;
  def?: UpstreamDef;
  excluded: boolean;
}

/**
 * Every member a group's preset gives it, the ones it leaves out included: the ids come from core's
 * view of the group without `exclude` (`POST upstream-group-drafts/resolve`), each member's
 * definition from the upstreams core serves (an owned member that is in the group) or, for one
 * left out or a draft's, from core's view of its upstream preset (the API gives a group's members
 * by id only: API-NEEDS A-12).
 */
export function usePresetMembers(group: { id: string; preset: PresetRef | null; exclude: string[] }, upstreams: UpstreamDef[] | undefined): { members: PresetMember[]; reading: boolean; problem: string | null } {
  const id = group.id || "draft";
  const all = useDraftView("group", group.preset ? { id, name: id, preset: group.preset } : null);
  const ids = group.preset && all.data && sameJson(presetRefOf(all.data.stored), group.preset) ? ((all.data.effective as { members?: string[] }).members ?? []) : [];
  const by = new Map((upstreams ?? []).map((u) => [u.id ?? "", u]));
  const missing = ids.filter((m) => !by.has(m) || by.get(m)?.owner !== group.id);
  const views = useQueries({
    queries: missing.map((m) => {
      const ref = group.preset ? memberPreset(group.preset, slotOf(id, m)) : null;
      const draft = { id: "member", name: "member", preset: ref };
      return { queryKey: ["upstream-draft", draft], queryFn: () => resolveUpstreamDraft(draft), enabled: ref !== null, staleTime: Infinity, retry: false };
    }),
  });
  // A member core has not built yet is named as core names the members it builds: the service, DoT or DoH, and the address.
  const derived = new Map(
    missing.map((m, i) => {
      const v = views[i]?.data;
      const def = v?.effective as UpstreamDef | undefined;
      const title = v?.chain.find((l) => l.layer === "preset")?.title;
      return [m, def ? { ...def, id: m, name: title ? `${title} ${def.protocol === "doh" ? "DoH" : "DoT"} ${def.ip ?? ""}` : m } : undefined];
    }),
  );
  return {
    members: ids.map((m) => {
      const slot = slotOf(id, m);
      const own = by.get(m);
      return { id: m, slot, def: own?.owner === group.id ? own : derived.get(m), excluded: group.exclude.includes(slot) };
    }),
    reading: !!group.preset && (all.isPending || views.some((v) => v.isPending && v.fetchStatus !== "idle")),
    problem: all.data?.preset_problem ?? null,
  };
}
