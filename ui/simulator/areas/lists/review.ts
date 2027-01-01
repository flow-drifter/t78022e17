// A save that lets the subdomains of a feed's names through is refused until somebody accepts it.
import type { BundleDef, FeedDef } from "../../../src/api/types";
import type { ReachOption, SubdomainsReview, WidePlace } from "../../../src/api/subdomains-review";
import { hash, sorted } from "../../ids";
import { Refusal } from "../../routes";
import type { ListsState } from "./state";

/** What makes a feed's rules cover more names than its lines name. */
function options(def: FeedDef): ReachOption[] {
  const o = def.format_options ?? {};
  return [...(o.domains_as === "subdomains" ? ["domains_as" as const] : []), ...(o.all_as_dns ? ["all_as_dns" as const] : []), ...(o.important_all_as_dns ? ["important_all_as_dns" as const] : [])];
}

interface Change {
  feed?: FeedDef;
  bundle?: BundleDef;
}

/** The places where a bundle's names let something through. */
function widePlaces(s: ListsState): WidePlace[] {
  const { config } = s.core;
  const allow = config.bundles.list().filter((b) => b.purpose === "allow").map((b): WidePlace => ({ role: "allow", bundle: b.id ?? "" }));
  const exclusion = (provider: string, profile: string | null) => (bundle: string): WidePlace => ({ role: "lookup_exclusion", bundle, provider, profile });
  const scopes = config["lookup-providers"].list().flatMap((p) => (p.scope?.exclude_bundles ?? []).map(exclusion(p.id ?? "", null)));
  const own = config.profiles.list().flatMap((p) => (p.lookup_providers ?? []).flatMap((a) => (a.exclude_bundles ?? []).map(exclusion(a.provider ?? "", p.id ?? ""))));
  return [...allow, ...scopes, ...own];
}

/** Every feed that lets subdomains through, with the places where it does. */
function places(s: ListsState, { feed, bundle }: Change): Map<string, { def: FeedDef; place: WidePlace }> {
  const { config } = s.core;
  const isNew = bundle?.purpose === "allow" && !config.bundles.has(bundle.id ?? "");
  const all = [...widePlaces(s), ...(isNew ? [{ role: "allow", bundle: bundle.id ?? "" } as const] : [])];
  return new Map(all.flatMap((place) => {
    const members = (bundle?.id === place.bundle ? bundle : config.bundles.get(place.bundle))?.feeds ?? [];
    return members.filter((m) => (m.rule_types ?? ["dns"]).includes("dns")).flatMap((m) => {
      const def = feed?.id === m.feed ? feed : config.feeds.get(m.feed);
      return def && options(def).length > 0 ? [[JSON.stringify([m.feed, place, options(def)]), { def, place }] as const] : [];
    });
  }));
}

/** Refuses a save that opens such places, unless `accept` names exactly these. */
export function acceptedSubdomains(s: ListsState, change: Change, accept: string | null | undefined) {
  const before = places(s, {});
  const added = [...places(s, change)].filter(([key]) => !before.has(key));
  const token = hash(sorted(added.map(([key]) => key)).join("\n")).slice(0, 32);
  if (added.length === 0 || accept === token) return;
  const feeds = [...new Set(added.map(([, { def }]) => def))].map((def) => {
    const { content } = s.feed(def.id ?? "");
    const of = added.filter(([, a]) => a.def === def);
    const samples = content.at(content.last).concat(content.at(content.last - 1)).filter((r) => r.type === "dns").map((r) => r.target);
    return { feed: def.id ?? "", places: of.map(([, { place }]) => place), options: options(def), names: { names: content.totals.dns, samples }, all_rules: null };
  });
  const details: SubdomainsReview = { total: feeds.length, accept: token, feeds };
  throw new Refusal(409, "subdomains_review", "the change lets the subdomains of a feed's names through; review them, then save again with accept_subdomains", { details });
}
