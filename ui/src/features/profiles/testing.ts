// What the profile tests share: core's captured answers with a small stateful profile list. What
// is not about profiles (the wait, a page of a list, the entity store, the pattern controls) is
// in test/helpers.ts, for every area.
import fixtures from "@/test/fixtures/core.json";
import w5 from "@/test/fixtures/w5.json";
import { T, entityStore, impact, optionsOf, page, tab, type Rec } from "@/test/helpers";
import { profileIntentView, profileView } from "@/test/local-core";
import { mockApi, mutations, type Call, type Route } from "@/test/mock-api";

export { T, impact, optionsOf, page, tab, type Rec };

const fx = fixtures as unknown as Record<string, Rec & { items: Rec[] }>;

const profileItems = fx["/profiles"]?.items ?? [];
const bundleItems = fx["/bundles"]?.items ?? [];
export const DEFAULT: Rec = profileItems[0] ?? {};
export const VALIDATOR: Rec = profileItems[1] ?? {};
export const KIDS: Rec = { ...DEFAULT, id: "kids", name: "Kids", block: ["block-common"], trial_bundles: ["block-new"], allow: ["allow-common"], query_log: "all" };
export const BUNDLES: Rec[] = [...bundleItems, { ...bundleItems[1], id: "block-new", name: "New list" }, { ...bundleItems[1], id: "block-extra", name: "Extra" }];
export const CLIENTS = [
  { name: "tablet", macs: ["02:11:22:33:44:55"], source_ips: [], profile: "kids", tags: [], position: 0 },
  { name: "lan", macs: [], source_ips: ["192.0.2.12/32"], profile: null, tags: [], position: 1 },
];
/** The lookup provider core's captures hold: security, its scope skips two bundles. */
export const Q9 = (w5 as unknown as Record<string, Rec>)["/lookup-providers/q9"];
export const BUNDLE_STATUS = fixtures["/bundle-status"] as unknown as Rec[];

/** A journal row for a change to a profile, as core writes it. */
export const profileChange = (id: number, at: string, profile: string, changes: Rec): Rec => ({ id, at, entity: "profile", entity_id: profile, source_ip: "127.0.0.1", diff: { op: "update", source: "ui", changes } });

/** One line of the trial metric with the given counts. */
export const trialMetric = (profile: string, bundle: string, counts: number[], edge: string | null = null) => ({
  step_s: 3600,
  series: [{ name: "trial_would_block", labels: { profile, bundle }, edge, points: counts.map((n, i) => [1795500000 + i * 3600, n]) }],
});

/** A core that keeps a profile list: reads, replaces, creates and deletes. `elsewhere` changes a profile behind the page's back. */
export function core(initial: Rec[] = [DEFAULT, VALIDATOR, KIDS], extra: Route[] = []) {
  // Profiles store their intent (#71): core's view of it answers `/resolved`, and reads get what
  // each runs with.
  const profiles = entityStore("profiles", initial, { view: profileIntentView, intentOf: (e) => profileView(e).stored, kept: ["system"] });
  const api = mockApi([...extra, ...profiles.routes, { method: "GET", path: "/bundles", body: page(BUNDLES) }, { method: "GET", path: "/clients", body: page(CLIENTS) }]);
  return { ...api, elsewhere: profiles.elsewhere, elsewhereIntent: profiles.elsewhereIntent, beforeNextWrite: profiles.beforeNextWrite, intent: profiles.intent, profile: profiles.get };
}

export const puts = (calls: Call[]) => mutations(calls).filter((c) => c.method === "PUT" && c.path.startsWith("/profiles/"));
