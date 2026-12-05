// What the upstream and group pages read beyond the entities (#12, decision record 0220 "Upstreams
// and groups"): the presets, an entity's view (`/resolved`), a draft's view, and what a group's
// preset members are (core's `preset_members`).
import { keepPreviousData, useQuery } from "@tanstack/react-query";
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

/** The longest id of a group that names a preset: its members' ids (`<group>--<slot>`) must fit 64 bytes. */
export const MAX_PRESET_GROUP_ID = 64 - OWNED_SEP.length - 8;

/** The group a view or a definition names as its owner (an owned member), or null. */
export const ownerOf = (v: unknown): string | null => (isPlain(v) && typeof v.owner === "string" && v.owner ? v.owner : null);

/** One member a group's preset gives it: its slot and id, what it is (when core could build it), and whether the group leaves it out. */
export interface PresetMember {
  id: string;
  slot: string;
  def?: UpstreamDef;
  excluded: boolean;
}

/** One entry of a group view's `effective.preset_members` (core's `net_live::view`). */
interface PresetMemberView {
  slot?: string;
  id?: string;
  left_out?: boolean;
  upstream?: UpstreamDef | null;
}

/**
 * Every member a group's preset gives it, the ones it leaves out included, as core's view of the
 * group's draft (`POST upstream-group-drafts/resolve` with its preset and `exclude`) lists them in
 * `effective.preset_members`: each with its slot, id and the upstream it is. Whether one is left
 * out follows the form's `exclude` at once (core's `left_out` says the same once it is read).
 */
export function usePresetMembers(group: { id: string; preset: PresetRef | null; exclude: string[] }): { members: PresetMember[]; reading: boolean; problem: string | null; error: unknown; retry: () => void } {
  const id = group.id || "draft";
  const view = useDraftView("group", group.preset ? { id, name: id, preset: group.preset, exclude: group.exclude } : null);
  const current = group.preset && view.data && sameJson(presetRefOf(view.data.stored), group.preset) ? view.data : undefined;
  const listed = isPlain(current?.effective) && Array.isArray(current.effective.preset_members) ? (current.effective.preset_members as PresetMemberView[]) : [];
  return {
    members: listed.map((m) => {
      const slot = m.slot ?? "";
      return { id: m.id ?? `${id}${OWNED_SEP}${slot}`, slot, def: m.upstream ?? undefined, excluded: group.exclude.includes(slot) };
    }),
    reading: !!group.preset && view.isPending,
    problem: view.data?.preset_problem ?? null,
    // A failed read, told apart from a preset core cannot build.
    error: current ? null : view.error,
    retry: () => void view.refetch(),
  };
}
