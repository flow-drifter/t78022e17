import type { Explanation, ForwardZoneDef, NameCheck, ProfileDef } from "../src/api/types";
import { answersWithRecords, outcomeName, underZone } from "../src/features/check/preview";

type Explain = (bundle: string) => Pick<Explanation, "outcome" | "matches"> | undefined;
export interface DemoCheck {
  decision: NameCheck["decision"];
  /** The rule that decides. */
  hit?: Explanation["matches"][number];
  /** The first bundle on trial that would block. */
  trial?: string;
}

/** Stands in for Core's `POST profiles/{id}/check-name`, for the few rules and settings the demo has. */
export function checkName(name: string, profile: ProfileDef, zones: readonly ForwardZoneDef[], explain: Explain): DemoCheck {
  const under = (...suffixes: string[]) => suffixes.some((s) => underZone(name, s));
  const local = (rcode: string, ...addresses: string[]): DemoCheck => ({ decision: { kind: "local", rcode, addresses } });
  if (under("localhost")) return local("NOERROR", "127.0.0.1");
  if (under("invalid", "onion")) return local("NXDOMAIN");
  const zone = zones
    .flatMap(({ id = "", zone = "", group = "" }) => (zone && profile.forward_zones?.includes(id) && under(zone) ? [{ id, zone, group }] : []))
    .toSorted((a, b) => b.zone.length - a.zone.length)[0];
  if (zone) return { decision: { kind: "forward", zone: zone.id, group: zone.group } };
  if (under("local", "home.arpa", "test")) return local("NXDOMAIN");

  let exception: string | null = null;
  for (const bundle of [...(profile.allow ?? []), ...(profile.block ?? [])]) {
    const found = explain(bundle);
    const outcome = outcomeName(found?.outcome);
    const hit = found?.matches.find((m) => m.role === "decisive");
    if (outcome === "allow" || outcome === "block") return { decision: { kind: outcome, bundle }, hit };
    if (outcome === "rewrite") return { decision: { kind: "replace", bundle, records: answersWithRecords(found?.outcome) }, hit };
    if (outcome === "exception") exception ??= bundle;
  }
  const trial = profile.trial_bundles?.find((b) => ["block", "rewrite"].includes(outcomeName(explain(b)?.outcome)));
  return { decision: { kind: "none", exception, rewrite: null }, trial };
}
