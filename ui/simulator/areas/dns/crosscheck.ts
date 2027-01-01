// Where the group for independent DNS checks overlaps with the upstreams that devices' queries go to. Core then
// pauses the checks, as a resolver can't vouch for its own answers.
import { sorted } from "../../ids";
import type { UpstreamDef } from "../../../src/api/types";
import type { Core } from "../../core";
import type { Schemas } from "../../routes";

type Conflict = Schemas["CrosscheckConflict"];

/** The upstreams that forward queries, with the groups they do it in. */
function forwarding(core: Core): Map<string, string[]> {
  const { profiles, "forward-zones": zones, "upstream-groups": groups } = core.config;
  const used = new Set<string>();
  for (const profile of profiles.list()) {
    for (const id of [profile.upstream_group, ...(profile.forward_zones ?? []).map((z) => zones.get(z)?.group)]) if (id) used.add(id);
  }
  const out = new Map<string, string[]>();
  for (const group of sorted(used)) {
    for (const upstream of groups.get(group)?.upstreams ?? []) out.set(upstream, [...(out.get(upstream) ?? []), group]);
  }
  return out;
}

const domainOf = (host: string | null | undefined) => host?.toLowerCase().split(".").slice(-2).join(".");

function overlaps(check: UpstreamDef, other: UpstreamDef, via: string): Pick<Conflict, "code" | "detail" | "message">[] {
  if (check.id === other.id) {
    return [{ code: "crosscheck_forwards", detail: check.id ?? "", message: `upstream "${check.name}" answers the cross-check and also forwards queries (group ${via}); the cross-check needs upstreams that don't` }];
  }
  const out: Pick<Conflict, "code" | "detail" | "message">[] = [];
  if (check.operator && check.operator === other.operator) {
    out.push({ code: "crosscheck_operator", detail: check.operator, message: `cross-check upstream "${check.name}" is run by "${check.operator}", who also runs forwarding upstream "${other.name}" (group ${via}); pick one run by another operator` });
  }
  if (check.ip && check.ip === other.ip) {
    out.push({ code: "crosscheck_ip", detail: check.ip, message: `cross-check upstream "${check.name}" has the IP ${check.ip} of forwarding upstream "${other.name}" (group ${via})` });
  }
  const domain = domainOf(check.tls_host);
  if (domain && domain === domainOf(other.tls_host)) {
    out.push({ code: "crosscheck_domain", detail: domain, message: `cross-check upstream "${check.name}"'s TLS host shares the registrable domain "${domain}" with forwarding upstream "${other.name}" (group ${via})` });
  }
  return out;
}

export function crosscheckConflicts(core: Core, group: string): Conflict[] {
  const { upstreams } = core.config;
  const others = forwarding(core);
  const nameOf = (id: string) => core.config["upstream-groups"].get(id)?.name ?? id;
  return (core.config["upstream-groups"].get(group)?.upstreams ?? []).flatMap((id) => {
    const check = upstreams.get(id);
    if (!check) return [];
    return [...others].flatMap(([otherId, groups]) => {
      const other = upstreams.get(otherId);
      if (!other) return [];
      return overlaps(check, other, groups.map(nameOf).join(", ")).map((o) => ({ ...o, upstream: id, forwarding_upstream: otherId, forwarding_groups: groups }));
    });
  });
}
