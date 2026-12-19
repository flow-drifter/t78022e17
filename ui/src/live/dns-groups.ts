import type {
  ForwardZoneDef,
  ProfileDef,
  ProxyDef,
  UpstreamDef,
  UpstreamGroupDef,
} from "@/api/types";
import {
  MAX_ASKED_MEMBERS,
  crosscheckConflicts,
  encryptedGroupProblem,
  forwardingGroupProblem,
  forwardingUpstreams,
  groupTransport,
  lookupGroupProblem,
} from "@/features/network/references";

export interface LiveDnsGroupContext {
  groups: readonly UpstreamGroupDef[];
  upstreams: readonly UpstreamDef[];
  proxies: readonly ProxyDef[];
  profiles?: readonly ProfileDef[];
  zones?: readonly ForwardZoneDef[];
}

export interface GroupUnavailableOptions {
  crosscheck?: boolean;
  allowPausedGroup?: string;
}

export interface ProposedGroupRequirements {
  encrypted?: boolean;
  independent?: boolean;
  lookup?: boolean;
}

export function isProxyReachableFromCore(
  proxyId: string | null | undefined,
  proxies: readonly ProxyDef[],
): boolean {
  if (!proxyId) return true;
  const proxy = proxies.find((p) => p.id === proxyId);
  return Boolean(proxy && proxy.reachable_from?.core !== false);
}

export function encryptedGroupUnavailableReason(
  group: Pick<UpstreamGroupDef, "upstreams" | "proxy">,
  upstreams: readonly UpstreamDef[],
  proxies: readonly ProxyDef[],
): string | null {
  if (!isProxyReachableFromCore(group.proxy, proxies)) {
    return "Proxy unavailable to Core";
  }
  const ids = group.upstreams ?? [];
  const allUpstreams = [...upstreams];
  const problem = encryptedGroupProblem(ids, allUpstreams);
  if (!problem) return null;
  if (ids.length === 0) return "No upstreams";
  const transport = groupTransport(ids, allUpstreams);
  if (transport === "plain" || transport === "mixed") return "Requires DoH or DoT";
  if (transport === "unknown") return "Missing upstream";
  return `Maximum ${MAX_ASKED_MEMBERS} upstreams`;
}

export function lookupGroupUnavailableReason(
  group: Pick<UpstreamGroupDef, "upstreams" | "proxy">,
  upstreams: readonly UpstreamDef[],
  proxies: readonly ProxyDef[],
): string | null {
  if (!isProxyReachableFromCore(group.proxy, proxies)) {
    return "Proxy unavailable to Core";
  }
  const ids = group.upstreams ?? [];
  const allUpstreams = [...upstreams];
  const problem = lookupGroupProblem(ids, allUpstreams);
  if (!problem) return null;
  if (ids.length === 0) return "No upstreams";
  const transport = groupTransport(ids, allUpstreams);
  if (transport === "mixed") return "Mixes plain and encrypted upstreams";
  if (transport === "unknown") return "Missing upstream";
  return `Maximum ${MAX_ASKED_MEMBERS} upstreams`;
}

export function classifyLiveDnsGroups({
  groups,
  upstreams,
  proxies,
  profiles = [],
  zones = [],
}: LiveDnsGroupContext) {
  const allUpstreams = [...upstreams];
  const forwarding = forwardingUpstreams([...profiles], [...zones], [...groups]);
  const byId = new Map<string, UpstreamGroupDef>();
  const encryptedExclusions = new Map<string, string>();
  const lookupExclusions = new Map<string, string>();
  const conflicts = new Map<string, string[]>();

  for (const group of groups) {
    const id = group.id ?? "";
    if (!id) continue;
    byId.set(id, group);

    const encReason = encryptedGroupUnavailableReason(group, upstreams, proxies);
    if (encReason) {
      encryptedExclusions.set(id, encReason);
    } else {
      const issues = crosscheckConflicts(group.upstreams ?? [], allUpstreams, forwarding);
      if (issues.length > 0) conflicts.set(id, issues);
    }

    const lkpReason = lookupGroupUnavailableReason(group, upstreams, proxies);
    if (lkpReason) lookupExclusions.set(id, lkpReason);
  }

  function unavailable(id: string, opts: GroupUnavailableOptions = {}): string | undefined {
    if (!id || id === "$create") return undefined;
    if (!byId.has(id)) return "Missing group";
    const base = encryptedExclusions.get(id);
    if (base) return base;
    if (opts.crosscheck && id !== opts.allowPausedGroup && conflicts.has(id)) {
      return "Shares a provider with device DNS";
    }
    return undefined;
  }

  function lookupUnavailable(id: string): string | undefined {
    if (!id || id === "$create") return undefined;
    if (!byId.has(id)) return "Missing group";
    return lookupExclusions.get(id);
  }

  function validateEncryptedGroup(id: string, opts: GroupUnavailableOptions = {}): string | null {
    if (!byId.has(id)) {
      return opts.crosscheck
        ? "Choose an independent encrypted upstream group reachable from Core."
        : "Choose an encrypted upstream group reachable from Core.";
    }
    const base = encryptedExclusions.get(id);
    if (base) {
      return `${base}. Choose an encrypted upstream group reachable from Core.`;
    }
    if (opts.crosscheck && id !== opts.allowPausedGroup && conflicts.has(id)) {
      return "Shares a provider with device DNS. Choose an independent encrypted upstream group reachable from Core.";
    }
    return null;
  }

  function validateProposedGroup(
    proposed: Pick<UpstreamGroupDef, "upstreams" | "proxy">,
    proposedUpstreams: readonly UpstreamDef[],
    reqs: ProposedGroupRequirements,
  ): string | null {
    const ids = proposed.upstreams ?? [];
    const mergedUpstreams = [...proposedUpstreams];
    if (proposed.proxy && groupTransport(ids, mergedUpstreams) === "plain") {
      return "Proxied groups require DoT or DoH upstreams.";
    }
    if (reqs.encrypted) {
      const reason = encryptedGroupUnavailableReason(proposed, mergedUpstreams, proxies);
      if (reason) {
        return `${reason}. Choose an encrypted upstream group reachable from Core.`;
      }
      if (reqs.independent) {
        const issues = crosscheckConflicts(ids, mergedUpstreams, forwarding);
        if (issues.length > 0) {
          return "Shares a provider with device DNS. Choose an independent encrypted upstream group reachable from Core.";
        }
      }
      return null;
    }
    if (reqs.lookup) {
      const reason = lookupGroupUnavailableReason(proposed, mergedUpstreams, proxies);
      if (reason) {
        return `${reason}. Choose a group reachable from Core with up to ${MAX_ASKED_MEMBERS} upstreams.`;
      }
      return null;
    }
    const fwdProblem = forwardingGroupProblem(ids, mergedUpstreams);
    if (fwdProblem) {
      return `This group ${fwdProblem.replace(/^it /, "")}.`;
    }
    return null;
  }

  return {
    unavailable,
    lookupUnavailable,
    validateEncryptedGroup,
    validateProposedGroup,
  };
}
