import type { BundleDef, ProfileDef } from "@/api/types";

/**
 * A name or IPv4 address that can go into an adblock rule as is. Outside text (a query name, an
 * entry key) with other characters could turn into a different rule (`$`, `|`, `^`, spaces), so
 * one-click edits refuse it. An IPv6 address too: `||2001:db8::1^` is a pattern over the address
 * text, which also matches `2001:db8::1:5`, and no allow form names an IPv6 address
 * (an exception with a scheme, `@@|https://[…]^`, is a browser rule).
 */
export function ruleSafe(name: string): boolean {
  return /^[a-z0-9_]([a-z0-9_.-]{0,252})$/i.test(name);
}

export function ruleFor(purpose: "allow" | "block", name: string): string {
  const n = name.replace(/\.$/, "").toLowerCase();
  return purpose === "allow" ? `@@||${n}^` : `||${n}^`;
}

export type Action = "allow" | "block";

export interface RuleReach {
  /** Bundles of the rule's kind that contain the list. */
  bundles: BundleDef[];
  /**
   * Profiles that use one of them as an allow (or block) list, with the bundle they use it through. For a
   * block, not those that also use an allow bundle with the list: the line allows the name for them.
   */
  profiles: { profile: ProfileDef; bundle: string }[];
  /** Bundles of another kind that hold the list too, with what the rule does there. */
  elsewhere: { bundle: BundleDef; what: string; profiles: ProfileDef[] }[];
}

function elsewhereReason(action: Action, kind: string) {
  if (action === "allow" && kind === "block") {
    return "the line is an exception there: it lifts only this feed's own blocks of the name, not another feed's";
  }
  if (action === "block" && kind === "allow") {
    return "every line allows there: a block line lets the name through";
  }
  if (kind === "ignore") return "blocks of the name by providers' feeds are ignored where this bundle is used";
  return "the line changes what this bundle covers (a lookup's scope, or its findings), not what is blocked";
}

function profilesUsingBundle(kind: string, bundleId: string, profiles: ProfileDef[]) {
  if (kind === "block") return profiles.filter((p) => (p.block ?? []).includes(bundleId));
  if (kind === "allow") return profiles.filter((p) => (p.allow ?? []).includes(bundleId));
  return [];
}

/**
 * Whom a rule added to `feed` reaches: the bundles holding the feed whose action is the rule's,
 * and the profiles that list one of them; and every other bundle that holds the feed, where the
 * same line does something else: a block line in an allow bundle allows the name, and allow bundles are
 * asked first, so a profile that uses the feed both ways isn't blocked; an allow line (`@@`) in a block
 * bundle is an exception to the blocks of its own feed alone, so it never unblocks a name another feed
 * blocks; and in a scope or reference bundle a line changes a lookup's scope or the bundle's findings,
 * not what is blocked.
 */
export function ruleReach(action: Action, feed: string, bundles: BundleDef[], profiles: ProfileDef[]): RuleReach {
  const holding = bundles.filter((b) => (b.purpose ?? "block") === action && (b.feeds ?? []).some((f) => f.feed === feed));
  const ids = new Set(holding.map((b) => b.id));
  const elsewhere = bundles
    .filter((b) => (b.purpose ?? "block") !== action && (b.feeds ?? []).some((f) => f.feed === feed))
    .map((b) => {
      const kind = b.purpose ?? "block";
      return {
        bundle: b,
        what: elsewhereReason(action, kind),
        profiles: profilesUsingBundle(kind, b.id ?? "", profiles),
      };
    });
  const letThrough = new Set(
    action === "block" ? elsewhere.filter((e) => e.bundle.purpose === "allow").flatMap((e) => e.profiles) : [],
  );
  const used: RuleReach["profiles"] = [];
  for (const p of profiles) {
    const via = ((action === "allow" ? p.allow : p.block) ?? []).find((b) => ids.has(b));
    if (via && !letThrough.has(p)) used.push({ profile: p, bundle: via });
  }
  return { bundles: holding, profiles: used, elsewhere };
}
