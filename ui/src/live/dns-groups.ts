import type {
  EdgeView,
  ForwardZoneDef,
  LookupProviderDef,
  ProfileDef,
  ProxyDef,
  Settings,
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
  lookupGroupOf,
  lookupGroupProblem,
  resolverGroupOf,
} from "@/features/network/references";
import { escapeControl } from "@/lib/text";

export interface LiveDnsGroupContext {
  groups: readonly UpstreamGroupDef[];
  upstreams: readonly UpstreamDef[];
  proxies: readonly ProxyDef[];
  profiles?: readonly ProfileDef[];
  zones?: readonly ForwardZoneDef[];
  edges?: readonly EdgeView[];
}

export interface ProxyReachRequirement {
  core?: boolean;
  edges?: readonly EdgeView[];
}

export interface GroupUnavailableOptions {
  crosscheck?: boolean;
  allowPausedGroup?: string;
  requireEdges?: boolean;
}

export interface ProposedGroupRequirements {
  encrypted?: boolean;
  independent?: boolean;
  lookup?: boolean;
  requireCore?: boolean;
  requireEdges?: boolean;
}

export interface GroupRoutingGuidance {
  errors: string[];
  warnings: string[];
}

export interface GroupConsumerRequirements {
  usedByProfile: boolean;
  usedByAssignedZone: boolean;
  usedByUnusedZone: boolean;
  usedBySyncLookup: boolean;
  usedByCoreLookup: boolean;
  usedByCoreSettings: boolean;
  requiresCore: boolean;
  requiresEdges: boolean;
  requiresEncrypted: boolean;
  maxMembers: number | undefined;
}

export const PLAIN_DNS_LOOKUP_WARNING =
  "Plain DNS sends unencrypted lookup queries over your network. Use an encrypted (DoT or DoH) upstream group unless this resolver is on a trusted local network.";

function proxyReachesEdge(proxy: ProxyDef, edgeId: string): boolean {
  const edges = proxy.reachable_from?.edges;
  if (edges === "all") return true;
  if (Array.isArray(edges)) return edges.includes(edgeId);
  return false;
}

const CORE_ONLY_REACH: ProxyReachRequirement = { core: true };
const NO_PROXY_REACH: ProxyReachRequirement = {};

function missingEdgeNames(proxy: ProxyDef, requiredEdges: readonly EdgeView[]): string[] {
  const missing: string[] = [];
  for (const edge of requiredEdges) {
    const edgeId = edge.id ?? "";
    if (edgeId && !proxyReachesEdge(proxy, edgeId)) {
      missing.push(escapeControl(edge.name || edgeId));
    }
  }
  return missing;
}

function gatewayPlural(count: number): string {
  return count === 1 ? "gateway" : "gateways";
}

/**
 * Checks whether `proxyId` satisfies Core and/or registered gateway reachability requirements,
 * matching `apps/picket-core/src/config/validate.rs` (`core_reach_rules` and `edge_reach_rules`).
 */
export function proxyReachabilityProblem(
  proxyId: string | null | undefined,
  proxies: readonly ProxyDef[],
  req: ProxyReachRequirement,
): string | null {
  if (!proxyId) return null;
  const proxy = proxies.find((p) => p.id === proxyId);
  if (!proxy) return `Missing proxy “${escapeControl(proxyId)}”`;

  const missingCore = Boolean(req.core) && proxy.reachable_from?.core === false;
  const requiredEdges = req.edges ?? [];
  const missingEdges = missingEdgeNames(proxy, requiredEdges);
  const edgeSuffix = `${gatewayPlural(missingEdges.length)} (${missingEdges.join(", ")})`;

  if (missingCore && missingEdges.length > 0) {
    return `Proxy unavailable to Core and ${edgeSuffix}`;
  }
  if (missingCore) return "Proxy unavailable to Core";
  if (missingEdges.length > 0) return `Proxy unavailable to ${edgeSuffix}`;
  return null;
}

export function isProxyReachableFromCore(
  proxyId: string | null | undefined,
  proxies: readonly ProxyDef[],
): boolean {
  return proxyReachabilityProblem(proxyId, proxies, { core: true }) === null;
}

export function isProxyReachableFromEdges(
  proxyId: string | null | undefined,
  proxies: readonly ProxyDef[],
  edges: readonly EdgeView[],
): boolean {
  return proxyReachabilityProblem(proxyId, proxies, { edges }) === null;
}

/**
 * True when any profile attaches `providerId` before answering (so every registered gateway runs
 * the provider, matching `apps/picket-core/src/lookups/mod.rs::sync_providers`).
 */
export function isLookupProviderSync(
  providerId: string | undefined,
  profiles: readonly ProfileDef[],
): boolean {
  if (!providerId) return false;
  return profiles.some((profile) =>
    (profile.lookup_providers ?? []).some(
      (att) => att.provider === providerId && att.timing === "before_answer",
    ),
  );
}

/**
 * The upstream group an HTTP lookup provider actively resolves hostnames through, or null when
 * it is a `dns` module or routes through an outbound proxy (matching `config/shared.rs::provider_dns_group`).
 */
export function activeHttpLookupDnsGroup(
  provider: Pick<LookupProviderDef, "module" | "proxy" | "dns_group">,
): string | null {
  if (provider.module === "dns" || provider.proxy) return null;
  return provider.dns_group || null;
}

/** True when every resolved member of `group` uses plain DNS (UDP or TCP). */
export function isPlainDnsGroup(
  group: Pick<UpstreamGroupDef, "upstreams"> | undefined,
  upstreams: readonly UpstreamDef[],
): boolean {
  const ids = group?.upstreams ?? [];
  if (ids.length === 0) return false;
  return groupTransport(ids, [...upstreams]) === "plain";
}

function encryptedProxyAdvisory(
  proxy: ProxyDef,
  ids: readonly string[],
  upstreams: readonly UpstreamDef[],
): string | null {
  const proxyLabel = escapeControl(proxy.name || proxy.id);
  if (proxy.protocol === "mtls_tunnel") {
    return `Routes through mTLS tunnel “${proxyLabel}”: the relay chooses the final destination, so member IP addresses and ports are ignored and the relay’s origin must present each upstream’s TLS name.`;
  }
  if (proxy.protocol !== "http" && proxy.protocol !== "https") return null;
  const hasDot = ids.some((id) => upstreams.find((u) => u.id === id)?.protocol === "dot");
  if (!hasDot) return null;
  return `DoT members connect through HTTP(S) proxy “${proxyLabel}” (typically port 853). Many HTTP proxies allow CONNECT only to port 443, so DoT may be refused there while DoH works.`;
}

function collectProxyRoutingGuidance(params: {
  proxyId: string;
  ids: readonly string[];
  transport: ReturnType<typeof groupTransport>;
  upstreams: readonly UpstreamDef[];
  proxies: readonly ProxyDef[];
  req: ProxyReachRequirement | undefined;
  errors: string[];
  warnings: string[];
}) {
  const { proxyId, ids, transport, upstreams, proxies, req, errors, warnings } = params;
  const proxy = proxies.find((p) => p.id === proxyId);
  if (!proxy) {
    errors.push(`Selected proxy “${escapeControl(proxyId)}” does not exist.`);
    return;
  }
  if (transport === "plain") {
    errors.push("Proxied groups require DoT or DoH upstreams; plain DNS cannot be routed through a proxy.");
  }
  if (req) {
    const reachErr = proxyReachabilityProblem(proxyId, proxies, req);
    if (reachErr) errors.push(`${reachErr}.`);
  }
  if (transport === "encrypted") {
    const advisory = encryptedProxyAdvisory(proxy, ids, upstreams);
    if (advisory) warnings.push(advisory);
  }
}

/**
 * Computes invalid route errors (Core 422) separately from permitted route advisory warnings
 * (Core `Outcome.warnings`: `proxy_dot_port` and `proxy_fixed_origin`).
 */
export function groupRoutingGuidance(
  group: Pick<UpstreamGroupDef, "upstreams" | "proxy">,
  upstreams: readonly UpstreamDef[],
  proxies: readonly ProxyDef[],
  req?: ProxyReachRequirement,
): GroupRoutingGuidance {
  const errors: string[] = [];
  const warnings: string[] = [];
  const ids = group.upstreams ?? [];
  const transport = groupTransport(ids, [...upstreams]);

  if (ids.length === 0) {
    errors.push("Add at least one upstream to this group.");
  } else if (transport === "unknown") {
    errors.push("One or more listed upstreams no longer exist.");
  } else if (transport === "mixed") {
    errors.push("Mixes plain DNS and encrypted upstreams; a group must use one or the other.");
  }

  if (group.proxy) {
    collectProxyRoutingGuidance({ proxyId: group.proxy, ids, transport, upstreams, proxies, req, errors, warnings });
  }

  return { errors, warnings };
}

/**
 * Computes exact consumer reachability and encryption requirements for an upstream group,
 * distinguishing profile-assigned forward zones from unused zones and ignoring inactive
 * `dns_group` values on proxied HTTP lookup providers.
 */
export function groupConsumerRequirements(
  groupId: string,
  context: {
    profiles: readonly ProfileDef[];
    zones: readonly ForwardZoneDef[];
    lookups: readonly LookupProviderDef[];
    settings?: Settings;
    edges: readonly EdgeView[];
  },
): GroupConsumerRequirements {
  const { profiles, zones, lookups, settings, edges } = context;
  const assignedZoneIds = new Set<string>();
  for (const profile of profiles) {
    for (const zid of profile.forward_zones ?? []) assignedZoneIds.add(zid);
  }

  const usedByProfile = profiles.some((p) => p.upstream_group === groupId);
  const matchingZones = zones.filter((z) => z.group === groupId);
  const usedByAssignedZone = matchingZones.some((z) => Boolean(z.id && assignedZoneIds.has(z.id)));
  const usedByUnusedZone = matchingZones.some((z) => !z.id || !assignedZoneIds.has(z.id));

  const dnsLookupUsers = lookups.filter((p) => lookupGroupOf(p) === groupId);
  const directHttpLookupUsers = lookups.filter((p) => activeHttpLookupDnsGroup(p) === groupId);
  const allLookupUsers = [...dnsLookupUsers, ...directHttpLookupUsers];

  const usedByCoreLookup = allLookupUsers.length > 0;
  const usedBySyncLookup = allLookupUsers.some((p) => isLookupProviderSync(p.id, profiles));
  const usedByCoreSettings =
    resolverGroupOf(settings) === groupId ||
    settings?.dnssec?.group === groupId ||
    settings?.crosscheck?.group === groupId;

  const requiresCore = usedByCoreSettings || usedByCoreLookup;
  const requiresEdges = (usedByProfile || usedByAssignedZone || usedBySyncLookup) && edges.length > 0;
  const requiresEncrypted = usedByCoreSettings || directHttpLookupUsers.length > 0;
  const maxMembers = requiresEncrypted || dnsLookupUsers.length > 0 ? MAX_ASKED_MEMBERS : undefined;

  return {
    usedByProfile,
    usedByAssignedZone,
    usedByUnusedZone,
    usedBySyncLookup,
    usedByCoreLookup,
    usedByCoreSettings,
    requiresCore,
    requiresEdges,
    requiresEncrypted,
    maxMembers,
  };
}

export function encryptedGroupUnavailableReason(
  group: Pick<UpstreamGroupDef, "upstreams" | "proxy">,
  upstreams: readonly UpstreamDef[],
  proxies: readonly ProxyDef[],
  req?: ProxyReachRequirement,
): string | null {
  const proxyErr = proxyReachabilityProblem(group.proxy, proxies, req ?? CORE_ONLY_REACH);
  if (proxyErr) return proxyErr;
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
  req?: ProxyReachRequirement,
): string | null {
  const proxyErr = proxyReachabilityProblem(group.proxy, proxies, req ?? CORE_ONLY_REACH);
  if (proxyErr) return proxyErr;
  const ids = group.upstreams ?? [];
  const allUpstreams = [...upstreams];
  const problem = lookupGroupProblem(ids, allUpstreams);
  if (problem) {
    if (ids.length === 0) return "No upstreams";
    const transport = groupTransport(ids, allUpstreams);
    if (transport === "mixed") return "Mixes plain and encrypted upstreams";
    if (transport === "unknown") return "Missing upstream";
    return `Maximum ${MAX_ASKED_MEMBERS} upstreams`;
  }
  if (group.proxy && groupTransport(ids, allUpstreams) === "plain") {
    return "Proxied groups require DoH or DoT";
  }
  return null;
}

export function forwardingGroupUnavailableReason(
  group: Pick<UpstreamGroupDef, "upstreams" | "proxy">,
  upstreams: readonly UpstreamDef[],
  proxies: readonly ProxyDef[],
  req?: ProxyReachRequirement,
): string | null {
  const proxyErr = proxyReachabilityProblem(group.proxy, proxies, req ?? NO_PROXY_REACH);
  if (proxyErr) return proxyErr;
  const ids = group.upstreams ?? [];
  const allUpstreams = [...upstreams];
  const problem = forwardingGroupProblem(ids, allUpstreams);
  if (problem) {
    if (ids.length === 0) return "No upstreams";
    const transport = groupTransport(ids, allUpstreams);
    if (transport === "mixed") return "Mixes plain and encrypted upstreams";
    return "Missing upstream";
  }
  if (group.proxy && groupTransport(ids, allUpstreams) === "plain") {
    return "Proxied groups require DoH or DoT";
  }
  return null;
}

/**
 * Validates whether a lookup provider's configured route (proxy, direct `dns_group`, or DNS
 * `servers.group`) is valid for the given attachment timing across Core and registered gateways.
 */
export function lookupProviderRouteProblem(
  provider: Pick<LookupProviderDef, "module" | "proxy" | "dns_group" | "config">,
  context: {
    groups: readonly UpstreamGroupDef[];
    upstreams: readonly UpstreamDef[];
    proxies: readonly ProxyDef[];
    edges: readonly EdgeView[];
    timing: "before_answer" | "after_answer";
  },
): string | null {
  const { groups, upstreams, proxies, edges, timing } = context;
  const req: ProxyReachRequirement = {
    core: true,
    edges: timing === "before_answer" ? edges : [],
  };

  if (provider.module === "dns") {
    const groupId = lookupGroupOf(provider);
    if (!groupId) return null;
    const group = groups.find((g) => g.id === groupId);
    if (!group) return `Upstream group “${escapeControl(groupId)}” does not exist.`;
    const reason = lookupGroupUnavailableReason(group, upstreams, proxies, req);
    return reason ? `Upstream group “${escapeControl(group.name || groupId)}”: ${reason}.` : null;
  }

  if (provider.proxy) {
    const proxyErr = proxyReachabilityProblem(provider.proxy, proxies, req);
    return proxyErr ? `${proxyErr}.` : null;
  }

  const dnsGroupId = activeHttpLookupDnsGroup(provider);
  if (!dnsGroupId) return null;
  const group = groups.find((g) => g.id === dnsGroupId);
  if (!group) return `Direct DNS group “${escapeControl(dnsGroupId)}” does not exist.`;
  const reason = encryptedGroupUnavailableReason(group, upstreams, proxies, req);
  return reason ? `Direct DNS group “${escapeControl(group.name || dnsGroupId)}”: ${reason}.` : null;
}

export function classifyLiveDnsGroups({
  groups,
  upstreams,
  proxies,
  profiles = [],
  zones = [],
  edges = [],
}: LiveDnsGroupContext) {
  const allUpstreams = [...upstreams];
  const forwarding = forwardingUpstreams([...profiles], [...zones], [...groups]);
  const byId = new Map<string, UpstreamGroupDef>();
  const conflicts = new Map<string, string[]>();

  for (const group of groups) {
    const id = group.id ?? "";
    if (!id) continue;
    byId.set(id, group);
    if (!encryptedGroupUnavailableReason(group, upstreams, proxies, { core: true })) {
      const issues = crosscheckConflicts(group.upstreams ?? [], allUpstreams, forwarding);
      if (issues.length > 0) conflicts.set(id, issues);
    }
  }

  function unavailable(id: string, opts: GroupUnavailableOptions = {}): string | undefined {
    if (!id || id === "$create") return undefined;
    const group = byId.get(id);
    if (!group) return "Missing group";
    const req: ProxyReachRequirement = { core: true, edges: opts.requireEdges ? edges : [] };
    const base = encryptedGroupUnavailableReason(group, upstreams, proxies, req);
    if (base) return base;
    if (opts.crosscheck && id !== opts.allowPausedGroup && conflicts.has(id)) {
      return "Shares a provider with device DNS";
    }
    return undefined;
  }

  function lookupUnavailable(id: string, opts: Pick<GroupUnavailableOptions, "requireEdges"> = {}): string | undefined {
    if (!id || id === "$create") return undefined;
    const group = byId.get(id);
    if (!group) return "Missing group";
    const req: ProxyReachRequirement = { core: true, edges: opts.requireEdges ? edges : [] };
    return lookupGroupUnavailableReason(group, upstreams, proxies, req) ?? undefined;
  }

  function forwardingUnavailable(id: string, opts: Pick<GroupUnavailableOptions, "requireEdges"> = {}): string | undefined {
    if (!id || id === "$create") return undefined;
    const group = byId.get(id);
    if (!group) return "Missing group";
    const req: ProxyReachRequirement = { edges: opts.requireEdges ? edges : [] };
    return forwardingGroupUnavailableReason(group, upstreams, proxies, req) ?? undefined;
  }

  function validateEncryptedGroup(id: string, opts: GroupUnavailableOptions = {}): string | null {
    const group = byId.get(id);
    const scopeHint = opts.requireEdges && edges.length > 0 ? "Core and all gateways" : "Core";
    if (!group) {
      return opts.crosscheck
        ? `Choose an independent encrypted upstream group reachable from ${scopeHint}.`
        : `Choose an encrypted upstream group reachable from ${scopeHint}.`;
    }
    const req: ProxyReachRequirement = { core: true, edges: opts.requireEdges ? edges : [] };
    const base = encryptedGroupUnavailableReason(group, upstreams, proxies, req);
    if (base) {
      return `${base}. Choose an encrypted upstream group reachable from ${scopeHint}.`;
    }
    if (opts.crosscheck && id !== opts.allowPausedGroup && conflicts.has(id)) {
      return "Shares a provider with device DNS. Choose an independent encrypted upstream group reachable from Core.";
    }
    return null;
  }

  function formatReachScopeHint(core: boolean, requireEdges: boolean): string {
    const needsEdges = requireEdges && edges.length > 0;
    if (core && needsEdges) return "Core and all gateways";
    if (needsEdges) return "all gateways";
    return "Core";
  }

  function validateEncryptedProposed(
    proposed: Pick<UpstreamGroupDef, "upstreams" | "proxy">,
    ids: readonly string[],
    mergedUpstreams: UpstreamDef[],
    reqs: ProposedGroupRequirements,
    req: ProxyReachRequirement,
    scopeHint: string,
  ): string | null {
    const reason = encryptedGroupUnavailableReason(proposed, mergedUpstreams, proxies, req);
    if (reason) {
      return `${reason}. Choose an encrypted upstream group reachable from ${scopeHint}.`;
    }
    if (reqs.independent && crosscheckConflicts([...ids], mergedUpstreams, forwarding).length > 0) {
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
    const core = Boolean(reqs.encrypted || reqs.lookup || reqs.requireCore);
    const req: ProxyReachRequirement = {
      core,
      edges: reqs.requireEdges ? edges : [],
    };
    const scopeHint = formatReachScopeHint(core, Boolean(reqs.requireEdges));

    if (proposed.proxy && groupTransport(ids, mergedUpstreams) === "plain") {
      return "Proxied groups require DoT or DoH upstreams.";
    }
    if (reqs.encrypted) {
      return validateEncryptedProposed(proposed, ids, mergedUpstreams, reqs, req, scopeHint);
    }
    if (reqs.lookup) {
      const reason = lookupGroupUnavailableReason(proposed, mergedUpstreams, proxies, req);
      return reason ? `${reason}. Choose a group reachable from ${scopeHint} with up to ${MAX_ASKED_MEMBERS} upstreams.` : null;
    }
    const fwdReason = forwardingGroupUnavailableReason(proposed, mergedUpstreams, proxies, req);
    return fwdReason ? `${fwdReason}.` : null;
  }

  return {
    unavailable,
    lookupUnavailable,
    forwardingUnavailable,
    validateEncryptedGroup,
    validateProposedGroup,
  };
}
