// The reads the Protect area's profile pages make beyond the configuration entities.
import { useQuery } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import { qk, useEntities, useMetrics, useSettings } from "@/api/queries";
import type { ChartLine, ResolvedView, Window } from "@/api/types";
import { sumLine } from "@/components/charts/series";
import { useSeenDevices } from "@/features/devices/devices-page";
import { reachOf, type Reach } from "./model";

/** The key of a profile's resolved view (#71): under its entity's, so whatever reads the profile again reads it too. */
export const profileResolvedKey = (id: string) => [...qk.entity("profiles", id), "resolved"] as const;

/** `GET profiles/{id}/resolved`: its intent, what it inherits, what it runs with, and where each field comes from. */
export async function getProfileResolved(id: string, signal?: AbortSignal): Promise<ResolvedView> {
  return usableIntent(await unwrap(client.GET("/api/ui/v1/profiles/{id}/resolved", { params: { path: { id } }, signal })));
}

/**
 * A view whose stored intent can be used: what an entity sets here, as an object (`{}` sets
 * nothing, and is one). Core refuses a view over an intent it can't read (`intent_unreadable`);
 * one that still came back without an object would let a copy or a save drop what is set here.
 */
export function usableIntent(v: ResolvedView): ResolvedView {
  if (v.stored === null || typeof v.stored !== "object" || Array.isArray(v.stored)) {
    throw new Error("Core could not read what this sets here, so it is not copied or changed from this page. Retry once core can read it.");
  }
  return v;
}

export function useProfileResolved(id: string | undefined) {
  return useQuery({ queryKey: profileResolvedKey(id ?? ""), queryFn: ({ signal }) => getProfileResolved(id ?? "", signal), enabled: id !== undefined && id !== "" });
}

/**
 * Core's view of a profile to copy (#71): read when the copy's page opens, never taken from a read
 * another page cached, and not read again under the reader's edits.
 */
export function useProfileCopySource(id: string | undefined) {
  return useQuery({
    queryKey: ["profile-copy", id ?? ""],
    queryFn: ({ signal }) => getProfileResolved(id ?? "", signal),
    enabled: id !== undefined && id !== "",
    gcTime: 0,
    staleTime: Infinity,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    retry: false,
  });
}

/** The key a profile's saved change is followed under on its way to the edges (features/rollout/follow.ts). */
export const profileFollowKey = (id: string) => `profile:${id}`;

/**
 * `GET trial-results`: what one bundle on trial would have blocked in one profile over a preset
 * window ending now (the read takes nothing else: API-NEEDS A-1). Events do not refresh it, so it
 * repeats on the page's schedule.
 */
export function useTrialResults(profile: string, bundle: string, window: Window, edge: string, refetchInterval: number | false = false) {
  return useQuery({
    queryKey: ["trial-results", profile, bundle, window, edge],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/trial-results", { params: { query: { profile, bundle, window, edge } }, signal })),
    refetchInterval,
  });
}

export const TRIAL_SERIES = "trial_would_block";

/** The lines of `trial_would_block` that belong to one profile, and to one bundle of it when given. */
export const trialLines = (lines: ChartLine[], profile: string, bundle?: string) => lines.filter((l) => l.labels.profile === profile && (bundle === undefined || l.labels.bundle === bundle));

/**
 * The matches core counted for one trial in a window, from the metric: null while it is unread. A
 * trial with no line has counted none: core starts a line with its first match.
 */
export function trialCount(lines: ChartLine[] | undefined, profile: string, bundle: string): number | null {
  if (!lines) return null;
  return trialLines(lines, profile, bundle).reduce((n, l) => n + (sumLine(l) ?? 0), 0);
}

/** A profile's trials' would-have-blocked counts over a window, from the metric core keeps per edge, profile and bundle. */
export function useTrialCounts(window: Window, edge = "all", enabled = true) {
  return useMetrics([TRIAL_SERIES], window, edge, { enabled });
}

/** How many of a profile's newest journal rows the profile pages read. */
export const CHANGES_READ = 200;

/** The newest rows of the configuration journal for one profile (`GET config-changes?entity=profile&entity_id=`, A-32), newest first. */
export function useNewestChanges(profileId: string, enabled = true) {
  return useQuery({
    // Under the journal's key, so whatever refreshes the journal refreshes this; a key of its own
    // beside the paged journal view (Settings), whose data has another shape.
    queryKey: [...qk.changes, "profile", profileId, CHANGES_READ],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/config-changes", { params: { query: { entity: "profile", entity_id: profileId, limit: CHANGES_READ } }, signal })),
    enabled,
  });
}

/** Who gets a profile by the client list and the default: null while what it is worked out from is unread. */
export function useReach(profileId: string): { reach: Reach | null; failed: boolean; defaultProfile: string | null } {
  const clients = useEntities("clients");
  const devices = useSeenDevices();
  const settings = useSettings();
  const endpoint = useEndpointDevices(profileId);
  const def = settings.data?.settings.default_profile ?? null;
  if (!clients.data || !devices.data || !settings.data) return { reach: null, failed: !!(clients.error || devices.error || settings.error), defaultProfile: def };
  return { reach: { ...reachOf(profileId, clients.data, devices.data.items, def), endpoint }, failed: false, defaultProfile: def };
}

/**
 * The devices whose logged queries chose the profile by a listener endpoint in the last 24 h
 * (`GET /profiles/{id}/reach`, `by_reason.listener_endpoint`, API-NEEDS A-4); null until read
 * or when the read failed.
 */
export function useEndpointDevices(profileId: string): { devices: number; complete: boolean } | null {
  const q = useQuery({
    queryKey: ["devices", "reach", profileId],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/profiles/{id}/reach", { params: { path: { id: profileId }, query: { window: "24h" } }, signal })),
    enabled: profileId !== "",
  });
  return q.data ? { devices: q.data.by_reason.listener_endpoint ?? 0, complete: q.data.complete } : null;
}
