// Every setting the UI has a control for, as "Find a setting" looks for it: its name, where it is
// (the page, its tab and the part of it), and core's path for it. Made from what the pages already
// hold (their field labels, their parts), so a setting added to a form is found without a list
// to keep here.
import type { LinkProps } from "@tanstack/react-router";
import type { EntityKind } from "@/api/entities";
import type { FeedDef, ListenerDef, UpstreamDef } from "@/api/types";
import { partOf, type Part } from "@/components/patterns/steps";
import { BUNDLE_LABELS } from "@/features/bundles/settings";
import { LABELS as EDGE_LABELS } from "@/features/edges/settings";
import { EDGE_PARTS } from "@/features/edges/steps";
import { PROVIDER_LABELS } from "@/features/feed-providers/settings";
import { PROVIDER_PARTS } from "@/features/feed-providers/steps";
import { FEED_LABELS, gateSpecs } from "@/features/feeds/settings";
import { FEED_PARTS } from "@/features/feeds/steps";
import { LABELS as LISTENER_LABELS, PATHS as LISTENER_PATHS } from "@/features/listeners/listener-page";
import { LOOKUP_LABELS } from "@/features/lookup-providers/settings";
import { LOOKUP_PARTS } from "@/features/lookup-providers/steps";
import { FIELDS } from "@/features/profiles/model";
import { PROFILE_PARTS } from "@/features/profiles/steps";
import { SETTINGS } from "@/features/settings/model";
import { tabLabel } from "@/features/settings/tabs";
import { LABELS as TRUST_STORE_LABELS } from "@/features/trust-stores/trust-store-form";
import { LABELS as GROUP_LABELS } from "@/features/upstreams/group-page";
import { LABELS as UPSTREAM_LABELS } from "@/features/upstreams/upstream-page";
import { LABELS as ZONE_LABELS } from "@/features/upstreams/zone-page";

/** What holds settings: a kind of object, each with a page of its own. */
export interface Holder {
  /** One of them, and all of them, as their pages name them. */
  one: string;
  many: string;
  entity: EntityKind | "edges";
  to: LinkProps["to"];
  /** The path's parameter that takes the object's id. */
  param: string;
}

export interface FoundSetting {
  /** Core's path for it, which its form knows it by. */
  path: string;
  label: string;
  /** Null for a setting of Picket itself, on the Settings page. */
  holder: Holder | null;
  /** Where on the page: the part's name. */
  place?: string;
  search: Record<string, string>;
  /** What it does, where the page has it as text. */
  help?: string;
  /** Core's path, where the form knows the setting by another. */
  corePath?: string;
  /** Whether one of the holder's objects has it, where not all do. */
  fits?: (object: unknown) => boolean;
}

interface Place {
  place?: string;
  search: Record<string, string>;
}

/** A holder's settings from its labels. Left out: the id, which never changes, what its menu changes, and a name that only stands for a group of the others. */
function of(holder: Holder, labels: Record<string, string>, place: (path: string) => Place): FoundSetting[] {
  const paths = Object.keys(labels).filter((p) => p !== "id" && p !== "preset" && !Object.keys(labels).some((q) => q.startsWith(`${p}.`) && labels[q] !== labels[p]));
  const seen = new Set<string>();
  return paths.flatMap((path) => {
    const label = labels[path] ?? path;
    if (seen.has(label)) return [];
    seen.add(label);
    return [{ path, label, holder, ...place(path) }];
  });
}

const inPart =
  <K extends string>(parts: Record<K, Part>) =>
  (path: string): Place => {
    const step = partOf(parts, path);
    return step === undefined ? { search: { tab: "settings" } } : { place: parts[step].title, search: { tab: "settings", step } };
  };
const onSettings = (): Place => ({ search: { tab: "settings" } });
const onPage = (): Place => ({ search: {} });

const PROFILE: Holder = { one: "profile", many: "Profiles", entity: "profiles", to: "/profiles/$profileId", param: "profileId" };
const EDGE: Holder = { one: "edge", many: "Edges", entity: "edges", to: "/edges/$edgeId", param: "edgeId" };
const FEED: Holder = { one: "feed", many: "Feeds", entity: "feeds", to: "/feeds/$feedId", param: "feedId" };
const FEED_PROVIDER: Holder = { one: "feed provider", many: "Feed providers", entity: "feed-providers", to: "/feed-providers/$providerId", param: "providerId" };
const LOOKUP: Holder = { one: "lookup provider", many: "Lookup providers", entity: "lookup-providers", to: "/lookup-providers/$providerId", param: "providerId" };
const BUNDLE: Holder = { one: "bundle", many: "Bundles", entity: "bundles", to: "/bundles/$bundleId", param: "bundleId" };
const UPSTREAM: Holder = { one: "upstream", many: "Upstreams", entity: "upstreams", to: "/upstreams/$upstreamId", param: "upstreamId" };
const GROUP: Holder = { one: "upstream group", many: "Upstream groups", entity: "upstream-groups", to: "/upstream-groups/$groupId", param: "groupId" };
const ZONE: Holder = { one: "forward zone", many: "Forward zones", entity: "forward-zones", to: "/forward-zones/$zoneId", param: "zoneId" };
const TRUST_STORE: Holder = { one: "trust store", many: "Trust stores", entity: "trust-stores", to: "/trust-stores/$storeId", param: "storeId" };
const LISTENER: Holder = { one: "listener", many: "Listeners", entity: "listeners", to: "/listeners/$listenerId", param: "listenerId" };

const profileLabels = Object.fromEntries(Object.entries(FIELDS).map(([path, f]) => [path, f.label]));
function inProfile(path: string): Place {
  const section = FIELDS[path as keyof typeof FIELDS].section as keyof typeof PROFILE_PARTS;
  return { place: PROFILE_PARTS[section].title, search: { tab: "settings", step: section } };
}

/** A manual list has no download to judge, so most gates are not on its page. */
const hasGate = (path: string) => (feed: unknown) => gateSpecs(feed as FeedDef).some((g) => g.path === path && g.applies?.applies !== false);

/** The listener settings that only some protocols have. */
const LISTENER_PROTO: Record<string, ListenerDef["proto"][]> = { udp_payload: ["dns"], "tls.managed": ["dot", "doh"], api: ["doh"] };
const hasProto = (path: string) => (l: unknown) => LISTENER_PROTO[path]?.includes((l as ListenerDef).proto) ?? true;

export const FOUND_SETTINGS: FoundSetting[] = [
  ...of(PROFILE, profileLabels, inProfile),
  ...of(EDGE, EDGE_LABELS, inPart(EDGE_PARTS)),
  ...of(LOOKUP, LOOKUP_LABELS, inPart(LOOKUP_PARTS)).filter((s) => s.path !== "module"),
  ...of(FEED_PROVIDER, PROVIDER_LABELS, inPart(PROVIDER_PARTS)),
  ...of(FEED, FEED_LABELS, inPart(FEED_PARTS)).map((s) => ({ ...s, fits: s.path.startsWith("update_gates.") ? hasGate(s.path) : undefined })),
  ...of(BUNDLE, BUNDLE_LABELS, onSettings),
  // One a group's preset builds (`owner`) has no settings of its own.
  ...of(UPSTREAM, UPSTREAM_LABELS, onPage).map((s) => ({ ...s, fits: (u: unknown) => !(u as UpstreamDef).owner })),
  ...of(GROUP, GROUP_LABELS, onPage),
  ...of(ZONE, ZONE_LABELS, onPage),
  ...of(TRUST_STORE, TRUST_STORE_LABELS, onPage),
  ...of(LISTENER, LISTENER_LABELS, onPage).map((s) => ({ ...s, corePath: LISTENER_PATHS[s.path as keyof typeof LISTENER_PATHS], fits: hasProto(s.path) })),
  ...SETTINGS.map((s): FoundSetting => ({ path: s.key, label: s.label, holder: null, place: tabLabel(s.tab), search: { tab: s.tab }, help: s.help })),
];

const words = (s: string) => s.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);

/**
 * The settings that hold every word typed, the best first: in the setting's name, before in where
 * it is or in core's path for it (`ttl`, `ack_wait_ms`), before in what it does. A typed word matches the
 * start of a word. The settings of `here`, the holder of the page that is open, come first among equals.
 */
export function findSettings(typed: string, here?: Holder | null): FoundSetting[] {
  const want = words(typed);
  if (want.length === 0) return [];
  const score = (s: FoundSetting): number => {
    const fields = [words(s.label), words(`${s.place ?? ""} ${s.holder?.many ?? "Settings"} ${s.path} ${s.corePath ?? ""}`), words(s.help ?? "")];
    let worst = 0;
    for (const w of want) {
      const at = fields.findIndex((f) => f.some((x) => x.startsWith(w)));
      if (at < 0) return Number.POSITIVE_INFINITY;
      worst = Math.max(worst, at);
    }
    return worst * 2 + (here !== undefined && s.holder === here ? 0 : 1);
  };
  return FOUND_SETTINGS.map((s) => ({ s, n: score(s) }))
    .filter((x) => x.n < Number.POSITIVE_INFINITY)
    .sort((a, b) => a.n - b.n)
    .map((x) => x.s);
}

/** The holder whose object's page is at `pathname`, with the object's id. A UniFi device's page (`device`) is its edge's when it is the gateway the edge runs on. */
export function holderAt(pathname: string): { holder: Holder; id: string; device?: string } | null {
  const [, area, id, ...rest] = pathname.split("/");
  if (area === "unifi-devices" && id) return { holder: EDGE, id: decodeURIComponent(id), device: decodeURIComponent(rest[0] ?? "") };
  if (!area || !id || rest.length > 0) return null;
  const holder = FOUND_SETTINGS.find((s) => s.holder?.to?.startsWith(`/${area}/`))?.holder;
  return holder ? { holder, id: decodeURIComponent(id) } : null;
}
