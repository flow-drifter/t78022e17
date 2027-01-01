// Upstreams, upstream groups, forward zones and lookup providers.
import type { Core } from "../core";
import { seedOf } from "../ids";
import type { Routes } from "../routes";
import { GROUP } from "../world";
import { groupHealth, upstreamHealth } from "./dns/health";
import { LookupStates, lookupRoutes } from "./dns/lookups";
import { seedDns } from "./dns/samples";
import { serverRoutes } from "./dns/servers";

/** The server that answered a forwarded query. */
export interface Answerer {
  group: string;
  upstream: string;
  ip: string;
  tls_host: string | null;
  operator: string | null;
}

export interface DnsArea {
  /** Who answers the queries of a profile, or of a name in one of its forward zones. */
  answererOf: (profile: string | null, name: string) => Answerer;
  /** What the lookup providers do: their calls, self-tests, caches and failures. */
  lookups: LookupStates;
  /** The groups and lookup providers of the sample. What is added later has no past. */
  known: ReadonlySet<string>;
}

function groupFor(core: Core, profile: string | null, name: string): string {
  const def = core.config.profiles.get(profile);
  const zones = (def?.forward_zones ?? []).map((id) => core.config["forward-zones"].get(id));
  const inZone = zones
    .filter((z) => z?.zone && (name === z.zone || name.endsWith(`.${z.zone}`)))
    .sort((a, b) => (b?.zone?.length ?? 0) - (a?.zone?.length ?? 0))[0];
  const group = inZone?.group ?? def?.upstream_group ?? GROUP.security;
  return core.config["upstream-groups"].has(group) ? group : GROUP.security;
}

export function createDns(core: Core): DnsArea {
  seedDns(core);
  const { "upstream-groups": groups, upstreams, "lookup-providers": providers } = core.config;
  return {
    known: new Set([...groups.ids(), ...providers.ids()]),
    lookups: new LookupStates(core),
    answererOf(profile, name) {
      const group = groupFor(core, profile, name);
      const def = groups.get(group);
      // Most go to the quickest server, and some to the next one.
      const members = def?.upstreams ?? [];
      const second = def?.strategy !== "failover" && members.length > 1 && seedOf(`answer:${name}`) % 10 > 6;
      const u = upstreams.get(members[second ? 1 : 0]);
      return { group, upstream: u?.id ?? "", ip: u?.ip ?? "", tls_host: u?.tls_host ?? null, operator: u?.operator ?? null };
    },
  };
}

export const dnsRoutes = {
  ...serverRoutes,
  ...lookupRoutes,
  "GET /upstreams/{id}/health": (core, { path, query }) => upstreamHealth(core, path.id, query.sender),
  "GET /upstream-groups/{id}/health": (core, { path, query }) => groupHealth(core, path.id, query.sender),
} satisfies Partial<Routes>;
