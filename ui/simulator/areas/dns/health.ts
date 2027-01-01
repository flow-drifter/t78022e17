// How the upstreams did in the last 24 hours, as Core or one gateway saw them.
import type { UpstreamDef, UpstreamGroupDef } from "../../../src/api/types";
import { isIpv6Address } from "../../../src/lib/ip";
import type { Core } from "../../core";
import { EDGE_HOME, seedOf } from "../../ids";
import { found, type Schemas } from "../../routes";
import { DAY } from "../../time";
import { QUAD9_SECOND } from "./samples";

interface Sender {
  id: string;
  name: string;
  online: boolean;
}

function senderOf(core: Core, id = "core"): Sender {
  if (id === "core") return { id, name: "Core", online: true };
  return { id, name: found(core.config.edges.get(id), "edge").name ?? id, online: core.gatewayOnline(id) };
}

/** What Core itself asks a group in a day, for the DNSSEC audit and the cross-check. */
function askedByCore(core: Core, group: string): number {
  if (core.sample === "new" || !core.areas.dns.known.has(group)) return 0;
  const { crosscheck, dnssec } = core.settings;
  const checks = (dnssec?.group === group ? 1 : 0) + (crosscheck?.enabled && crosscheck.group === group ? 0.4 : 0);
  return checks * 2_900 * core.outages.reduce((rest, o) => rest - (o.to - o.from) / DAY, 1);
}

interface Asked {
  queries: number;
  errors: number;
}

/** What a sender asked one server of these groups in the last day. A gateway's queries are those of the log. */
function askedOf(core: Core, sender: Sender, upstream: string, groups: readonly UpstreamGroupDef[]): Asked {
  if (sender.id !== "core") return core.areas.traffic.askedUpstream(sender.id, upstream, groups.map((g) => g.id ?? ""), core.now() - DAY);
  const queries = Math.round(groups.reduce((n, g) => n + askedByCore(core, g.id ?? "") * shareOf(g, upstream, sender, core), 0));
  const odd = seedOf(`errors:${upstream}:${sender.id}`) % 40 === 0;
  return { queries, errors: upstream === QUAD9_SECOND || odd ? Math.ceil(queries * 0.02) : 0 };
}

const canReach = (sender: Sender, upstream: UpstreamDef) => !isIpv6Address(upstream.ip ?? "") || sender.id === EDGE_HOME;

/** How much of a group's queries each member gets: the first nearly all with failover, the quickest most of them else. */
function shareOf(group: UpstreamGroupDef, member: string, sender: Sender, core: Core): number {
  const usable = (group.upstreams ?? []).filter((id) => canReach(sender, core.config.upstreams.get(id) ?? {}));
  const at = usable.indexOf(member);
  return (group.strategy === "failover" ? [0.97, 0.03] : [0.62, 0.24, 0.1, 0.03, 0.01])[at] ?? 0;
}

type Path = Pick<Schemas["UpstreamPathHealth"], "state" | "skipped_reason" | "queries_24h" | "errors_24h" | "median_ms">;

function skippedOf(core: Core, sender: Sender, upstream: UpstreamDef, proxy: string | null | undefined): string | null {
  if (proxy) return core.areas.system.proxyProblem(proxy, sender.id);
  return canReach(sender, upstream) ? null : "No IPv6 route from this sender.";
}

function stateOf({ online }: Sender, skipped: string | null, queries: number, errors: number): Path["state"] {
  if (skipped) return "skipped";
  if (!online) return "offline";
  if (queries === 0) return "no_data";
  return errors > 0 ? "errors" : "healthy";
}

function pathOf(core: Core, sender: Sender, upstream: UpstreamDef, groups: readonly UpstreamGroupDef[], proxy?: string | null): Path {
  const id = upstream.id ?? "";
  const skipped_reason = skippedOf(core, sender, upstream, proxy);
  const { queries, errors } = skipped_reason ? { queries: 0, errors: 0 } : askedOf(core, sender, id, groups);
  return {
    state: stateOf(sender, skipped_reason, queries, errors),
    skipped_reason,
    queries_24h: queries,
    errors_24h: errors,
    median_ms: queries === 0 ? null : 8 + (seedOf(`ms:${id}:${sender.id}`) % 240) / 10,
  };
}

const groupsOf = (core: Core, upstream: string) => core.config["upstream-groups"].list().filter((g) => g.upstreams?.includes(upstream));

export function upstreamHealth(core: Core, id: string, asked?: string): Schemas["UpstreamHealth"] {
  const upstream = found(core.config.upstreams.get(id), "upstream");
  const sender = senderOf(core, asked);
  const groups = groupsOf(core, id);
  const direct = groups.filter((g) => !g.proxy);
  const routed = groups.filter((g) => g.proxy);
  return {
    upstream_id: id,
    sender: sender.id,
    sender_name: sender.name,
    online: sender.online,
    paths: [
      ...(direct.length > 0 || routed.length === 0 ? [{ label: "Direct", group: null, proxy: null, proxy_name: null, ...pathOf(core, sender, upstream, direct) }] : []),
      ...routed.map((g) => {
        const name = core.config.proxies.get(g.proxy)?.name ?? g.proxy ?? "";
        return { label: `Via ${name}`, group: g.id, proxy: g.proxy, proxy_name: name, ...pathOf(core, sender, upstream, [g], g.proxy) };
      }),
    ],
  };
}

export function groupHealth(core: Core, id: string, asked?: string): Schemas["UpstreamGroupHealth"] {
  const group = found(core.config["upstream-groups"].get(id), "upstream group");
  const sender = senderOf(core, asked);
  return {
    group_id: id,
    sender: sender.id,
    sender_name: sender.name,
    online: sender.online,
    strategy: group.strategy ?? "fastest",
    proxy: group.proxy ?? null,
    proxy_name: group.proxy ? (core.config.proxies.get(group.proxy)?.name ?? group.proxy) : null,
    proxy_skipped_reason: group.proxy ? core.areas.system.proxyProblem(group.proxy, sender.id) : null,
    members: (group.upstreams ?? []).flatMap((member) => {
      const u = core.config.upstreams.get(member);
      if (!u) return [];
      return [{
        upstream_id: member, name: u.name ?? member, protocol: u.protocol ?? "dot", ip: u.ip ?? "", port: u.port ?? 853, operator: u.operator ?? null,
        owned: Boolean(u.owner), ...pathOf(core, sender, u, [group], group.proxy),
      }];
    }),
  };
}
