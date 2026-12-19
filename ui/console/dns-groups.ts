import { MAX_ASKED_MEMBERS, crosscheckConflicts, encryptedGroupProblem, forwardingGroupProblem, lookupGroupProblem, groupTransport, forwardingUpstreams, resolverGroupOf } from "../src/features/network/references";
import type { ProfileDef, Settings, UpstreamProtocol } from "../src/api/schema";
import type { Entry, Values } from "./catalog";

type Routes = { groups: Entry[]; upstreams: Entry[]; profiles: ProfileDef[]; zones: Entry[]; proxies: Entry[]; lookups: Entry[] };

function encryptedExclusionReason(ids: string[], transport: ReturnType<typeof groupTransport>) {
  if (!ids.length) return "No upstreams";
  if (transport === "plain" || transport === "mixed") return "Requires DoH or DoT";
  if (transport === "unknown") return "Missing upstream";
  return `Maximum ${MAX_ASKED_MEMBERS} upstreams`;
}

// Use the same eligibility checks for pickers and the proposed configuration before committing an edit.
export function dnsGroups(data: Routes) {
  const groups = data.groups.map((g) => ({
    id: g.id, name: g.name, proxy: String(g.values.proxy ?? ""), upstreams: [...data.upstreams.filter((u) => u.owner === g.id).map((u) => u.id), ...((g.values.members ?? []) as string[])],
  }));
  const forwarding = forwardingUpstreams(data.profiles, data.zones.map((z) => ({ id: z.id, group: String(z.values.group) })), groups);
  const servers = data.upstreams.map(({ id, name, values: v }) => ({
    id, name, ip: String(v.ip), operator: String(v.operator ?? ""), protocol: String(v.transport).toLowerCase() as UpstreamProtocol,
  }));
  const reachable = (g: Entry) => !g.values.proxy || data.proxies.some((p) => p.id === g.values.proxy && p.values.core === "Yes");
  const lookup = data.groups.filter((g, i) => reachable(g) && !lookupGroupProblem(groups[i]?.upstreams ?? [], servers));
  const exclusions = new Map<string, string>();
  data.groups.forEach((group, i) => {
    const ids = groups[i]?.upstreams ?? [];
    const problem = encryptedGroupProblem(ids, servers);
    if (!reachable(group)) exclusions.set(group.id, "Proxy unavailable to Core");
    else if (problem) exclusions.set(group.id, encryptedExclusionReason(ids, groupTransport(ids, servers)));
  });
  const encrypted = data.groups.filter((g) => !exclusions.has(g.id));
  const independent = encrypted.filter((g) =>
    !crosscheckConflicts(groups.find((row) => row.id === g.id)?.upstreams ?? [], servers, forwarding).length);
  function unavailable(id: string, crosscheck = false) {
    return exclusions.get(id) ?? (crosscheck && encrypted.some((g) => g.id === id) && !independent.some((g) => g.id === id)
      ? "Shares a provider with device DNS" : undefined);
  }
  function lookupProblem(v: Values) {
    if (v.module === "http_json") {
      if (v.proxy) return data.proxies.some((p) => p.id === v.proxy && p.values.core === "Yes")
        ? null : "Select a proxy reachable from Core.";
      return v.dnsGroup && !encrypted.some((g) => g.id === v.dnsGroup)
        ? "Choose an encrypted group reachable from Core." : null;
    }
    if (v.group) return lookup.some((g) => g.id === v.group) ? null : "Choose a group reachable from Core with up to eight upstreams.";
    const problem = lookupGroupProblem((v.servers ?? []) as string[], servers);
    return problem ? "Check DNS routing. The selection " + problem.replace(/^it /, "") + "." : null;
  }
  return { groups, servers, encrypted, independent, unavailable, lookup, lookupProblem };
}

export function groupSettings(settings: Settings, id: string) {
  return [
    { section: "dnssec", name: "DNSSEC audit", group: settings.dnssec?.group },
    { section: "crosscheck", name: "Independent DNS check", group: settings.crosscheck?.group },
    { section: "resolver", name: "Core DNS", group: resolverGroupOf(settings) },
  ].filter((setting) => setting.group === id);
}

export function validateDnsGroups(data: Routes, settings: Settings) {
  const { groups, servers, encrypted, lookupProblem } = dnsGroups(data);
  for (const group of groups) {
    const problem = forwardingGroupProblem(group.upstreams, servers);
    if (problem) throw Error("Check " + group.name + ". The group " + problem.replace(/^it /, "") + ".");
    if (group.proxy && groupTransport(group.upstreams, servers) === "plain")
      throw Error(group.name + " requires encrypted upstreams to use a proxy.");
  }
  // Provider overlap pauses cross-checks. Invalid transports and unreachable proxies still reject the edit.
  for (const [group, name] of [
    [settings.dnssec?.group, "DNSSEC audit"],
    [resolverGroupOf(settings), "Core DNS"],
    [settings.crosscheck?.group, "Independent DNS check"],
  ] as const)
    if (group && !encrypted.some((g) => g.id === group))
      throw Error(name + " requires an encrypted upstream group reachable from Core.");
  for (const provider of data.lookups) {
    const problem = lookupProblem(provider.values);
    if (problem) throw Error(provider.name + " lookup provider. " + problem);
  }
}
