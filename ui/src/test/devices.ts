// What core says of the devices a test serves, for the mock's `/devices/{key}`,
// `/devices/{key}/protection` and `/profiles/{id}/reach`: each device's records got the first
// profile served, as its network's. A test that states its own answer keeps it.
import type { ProfileDef, SeenDevice } from "@/api/types";

type Lookup = (p: string) => unknown;

const itemsOf = <T>(lookup: Lookup, path: string) => (lookup(path) as { items?: T[] } | undefined)?.items ?? [];
const day = () => ({ from: new Date(Date.now() - 86_400_000).toISOString(), to: new Date().toISOString(), step_s: 86_400, retained_from: null, clipped: false, complete: true, incomplete_reason: null });

/** `GET /devices/{key}`: the served list's device, null for one it doesn't have (core's 404), undefined for another path. */
export function deviceAnswer(path: string, lookup: Lookup): SeenDevice | null | undefined {
  const m = /^\/devices\/([^/]+)$/.exec(path);
  if (!m) return undefined;
  return itemsOf<SeenDevice>(lookup, "/devices").find((x) => x.key === decodeURIComponent(m[1]!)) ?? null;
}

/** `GET /devices/{key}/protection`: the device's records as one row. */
export function protectionAnswer(path: string, lookup: Lookup): unknown {
  const m = /^\/devices\/([^/]+)\/protection$/.exec(path);
  if (!m) return undefined;
  const key = decodeURIComponent(m[1]!);
  const d = itemsOf<SeenDevice>(lookup, "/devices").find((x) => x.key === key);
  const profile = itemsOf<ProfileDef>(lookup, "/profiles")[0]?.id ?? null;
  const observed = d && d.queries > 0 ? [{ profile, selected: "network_profile", edge: d.edge ?? "", listener: "plain-53", queries: d.queries, last_seen: d.last_seen ?? new Date().toISOString() }] : [];
  return { device: key, observed, complete: true, range: day() };
}

/** `GET /profiles/{id}/reach`: every served device for the first profile, none for another. */
export function reachAnswer(path: string, lookup: Lookup): unknown {
  const m = /^\/profiles\/([^/]+)\/reach$/.exec(path);
  if (!m) return undefined;
  const profile = decodeURIComponent(m[1]!);
  const mine = itemsOf<ProfileDef>(lookup, "/profiles")[0]?.id === profile ? itemsOf<SeenDevice>(lookup, "/devices").filter((d) => d.queries > 0) : [];
  const devices = mine.map((d) => ({ device: d.key, selected: "network_profile", queries: d.queries, last_seen: d.last_seen ?? new Date().toISOString() }));
  return { profile, devices, by_reason: mine.length ? { network_profile: mine.length } : {}, devices_total: mine.length, complete: true, range: day() };
}
