// Upstream groups with live defaults, and the members that a group's preset gives it: upstreams that Core builds on
// every read, under `<group>--<slot>`.
import type { UpstreamDef } from "../src/api/types";
import { ownedOf, viewOf } from "../src/test/net-model";
import type { Collection, Derived, Intent, Resolve } from "./collection";

/** `system` says whose a group is. It is no setting, so it has no layer. */
export const groupView: Resolve = ({ system, ...stored }) => {
  const view = viewOf("group", stored);
  return { ...view, effective: { ...view.effective, system: system === true } };
};

export function ownedUpstreams(groups: Collection<"upstream-groups">): Derived<"upstreams"> {
  const built = new WeakMap<Intent, Map<string, UpstreamDef>>();
  const of = (group: string): ReadonlyMap<string, UpstreamDef> => {
    const intent = groups.intent(group);
    if (!intent) return new Map();
    const members = built.get(intent) ?? new Map(ownedOf(intent).map((u) => [String(u.id), u as UpstreamDef]));
    built.set(intent, members);
    return members;
  };
  return {
    list: () => groups.ids().flatMap((id) => [...of(id).values()]),
    get: (id) => (id.includes("--") ? of(id.slice(0, id.lastIndexOf("--"))).get(id) : undefined),
  };
}
