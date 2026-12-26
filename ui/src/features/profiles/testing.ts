// What the profile tests share: core's captured answers with a small stateful profile list. What
// is not about profiles (the wait, a page of a list, the entity store, the pattern controls) is
// in test/helpers.ts, for every area.
import fixtures from "@/test/fixtures/core.json";
import { entityStore, page, type Rec } from "@/test/helpers";
import { profileIntentView, profileView } from "@/test/local-core";
import { mockApi, mutations, type Call, type Route } from "@/test/mock-api";

export { T, type Rec } from "@/test/helpers";

const fx = fixtures as unknown as Record<string, Rec & { items: Rec[] }>;

const profileItems = fx["/profiles"]?.items ?? [];
const bundleItems = fx["/bundles"]?.items ?? [];
export const DEFAULT: Rec = profileItems[0] ?? {};
export const VALIDATOR: Rec = profileItems[1] ?? {};
export const KIDS: Rec = { ...DEFAULT, id: "kids", name: "Kids", dns_name: "kids", block: ["block-common"], trial_bundles: ["block-new"], allow: ["allow-common"], query_log: "all" };
export const BUNDLES: Rec[] = [...bundleItems, { ...bundleItems[1], id: "block-new", name: "New list" }, { ...bundleItems[1], id: "block-extra", name: "Extra" }];

/** A core that keeps a profile list: reads, replaces, creates and deletes. `elsewhere` changes a profile behind the page's back. */
export function core(initial: Rec[] = [DEFAULT, VALIDATOR, KIDS], extra: Route[] = []) {
  // Profiles store their intent (#71): core's view of it answers `/resolved`, and reads get what
  // each runs with.
  const profiles = entityStore("profiles", initial, { view: profileIntentView, intentOf: (e) => profileView(e).stored, kept: ["system"] });
  const api = mockApi([...extra, ...profiles.routes, { method: "GET", path: "/bundles", body: page(BUNDLES) }]);
  return { ...api, elsewhere: profiles.elsewhere, elsewhereIntent: profiles.elsewhereIntent, beforeNextWrite: profiles.beforeNextWrite, intent: profiles.intent, profile: profiles.get };
}

export const puts = (calls: Call[]) => mutations(calls).filter((c) => c.method === "PUT" && c.path.startsWith("/profiles/"));
