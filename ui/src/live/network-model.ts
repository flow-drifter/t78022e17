import type {
  BindingView,
  NetworkPolicy,
  NetworkView,
  PolicyRow,
  ProfileDef,
  UnifiEdgeStatus,
} from "@/api/types";
import { FW_GRANULARITY, FW_MODE, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";

export const NONE_PROFILE = "none";

export type NatRuleView = PolicyRow["nat"][number];
export type NatStateValue = NonNullable<NatRuleView["state"]>;
export type NetworkSortColumn = "network" | "gateway" | "profile" | "firewall" | "redirect";

export interface NetworkSortState {
  column: NetworkSortColumn;
  desc: boolean;
}

export interface NetworkProtectionSummary {
  label: string;
  tone: string;
  verified: boolean;
  needsAttention: boolean;
  missingNatFamilies: readonly "ipv4"[];
  missingHelperFamilies: readonly ("ipv4" | "ipv6")[];
  helperIssue: string | null;
  /** The policy isn't read yet, so the label says nothing about the network. */
  loading?: boolean;
}

export interface UnifiedNetworkRow {
  key: string;
  edge: string;
  networkId: string;
  name: string;
  renamed: boolean;
  originalName: string | null;
  network: NetworkView | undefined;
  networkAbsent: boolean;
  policyRow: PolicyRow | undefined;
  primary: BindingView | undefined;
  additional: BindingView[];
  edgeUnifi: UnifiEdgeStatus | undefined;
  gatewayLabel: string;
  gatewayRemoved: boolean;
}

const ROUTED_PURPOSES = new Set(["remote-user-vpn", "site-vpn", "vpn-client"]);

export const BINDING_STATE_LABELS: Record<BindingView["state"], string> = {
  active: "Active",
  controller_changed: "Confirmation required",
  no_snapshot: "Waiting for inventory",
  object_missing: "Network missing",
  profile_missing: "Profile missing",
  object_disabled: "Network disabled",
  needs_network_profile: "Needs default profile",
};

export const NAT_STATE_LABELS: Record<NatStateValue, string> = {
  verified: "Verified",
  accepted: "Accepted (unverified)",
  missing: "Missing",
  conflict: "Conflict",
  unsupported: "Unsupported",
  no_target: "No target",
  failed: "Failed",
  cleanup_pending: "Cleanup pending",
};

export const DNS_STATE_LABELS: Record<string, string> = {
  off: "Off",
  redirect: "Redirected to Picket",
  redirect_after_sign_in: "Redirected to Picket after sign-in",
  reject: "Rejected at gateway",
  missing: "Missing rule",
  unavailable: "Unavailable",
};

export const DESTINATION_STATE_LABELS: Record<string, string> = {
  off: "Off",
  active: "Active",
  no_block: "No matching UniFi block",
  partial: "Partial block coverage",
  unavailable: "Unavailable",
};

export function encodeNetworkKey(edge: string, networkId: string): string {
  return `${edge}:${networkId}`;
}

/** The name of each network by its key. */
export function networkNames(networks: readonly NetworkView[] | undefined): Map<string, string> {
  return new Map((networks ?? []).map((n) => [encodeNetworkKey(n.edge, n.id ?? ""), n.name || n.id || ""]));
}

export function decodeNetworkKey(raw: string): { edge: string; networkId: string } | null {
  const sep = raw.indexOf(":");
  if (sep <= 0 || sep === raw.length - 1) return null;
  return { edge: raw.slice(0, sep), networkId: raw.slice(sep + 1) };
}

export function isRoutedNetworkPurpose(purpose: string | undefined): boolean {
  return Boolean(purpose && ROUTED_PURPOSES.has(purpose));
}

/** A LAN without a number is the untagged one. A VPN or WAN network has no VLAN. */
export function networkVlanLabel(network: NetworkView): string {
  if (network.vlan != null) return String(network.vlan);
  return network.purpose === "wan" || isRoutedNetworkPurpose(network.purpose) ? "—" : "Default";
}

export function isDefaultNetworkPolicy(policy: NetworkPolicy | undefined): boolean {
  if (!policy) return true;
  return (
    (policy.destination ?? "off") === "off" &&
    (policy.add_entries ?? true) &&
    (policy.granularity ?? "per_device") === "per_device" &&
    (policy.on_full ?? "reply_anyway") === "reply_anyway" &&
    !(policy.confirm_before_answer ?? false)
  );
}

export type CleanupOwnershipKind = "manual_dismissible" | "manual_unmarked" | "automatic";

export function cleanupOwnershipKind(
  nat: Pick<NatRuleView, "state" | "marker" | "error">,
): CleanupOwnershipKind | null {
  if (nat.state !== "cleanup_pending") return null;
  if (nat.error?.code === "unproven" || nat.error?.code === "released") {
    return nat.marker && nat.marker.length > 0 ? "manual_dismissible" : "manual_unmarked";
  }
  return "automatic";
}

export function alertNetworkId(details: unknown): string | undefined {
  if (!details || typeof details !== "object" || Array.isArray(details)) return undefined;
  const network = (details as Record<string, unknown>).network;
  return typeof network === "string" && network.trim().length > 0 ? network : undefined;
}

export function bindingStateLabel(state: BindingView["state"]): string {
  return BINDING_STATE_LABELS[state];
}

export function natStateLabel(state: NatRuleView["state"]): string {
  return state ? NAT_STATE_LABELS[state] : "Unknown";
}

export function dnsStateLabel(state: string | undefined): string {
  return (state && DNS_STATE_LABELS[state]) || (state ? escapeControl(state) : "Unknown");
}

export function destinationStateLabel(state: string | undefined): string {
  return (state && DESTINATION_STATE_LABELS[state]) || (state ? escapeControl(state) : "Unknown");
}

/** Every choice of "none" does the same, on a network, a client or a UniFi device. */
export const NONE_PROFILE_LABEL = "None (refuses DNS)";

export function profileDisplayName(profiles: readonly ProfileDef[], id: string | undefined): string {
  if (!id) return "Unmanaged";
  if (id === NONE_PROFILE) return "None";
  return escapeControl(profiles.find((p) => p.id === id)?.name || id);
}

export function primaryBindingOf(bindings: readonly BindingView[], edge: string, networkId: string): BindingView | undefined {
  return bindings.find((b) => b.edge === edge && b.object === networkId && !b.additional);
}

export function additionalBindingsOf(bindings: readonly BindingView[], edge: string, networkId: string): BindingView[] {
  return bindings.filter((b) => b.edge === edge && b.object === networkId && b.additional);
}

export function formatFirewallMode(dest: NetworkPolicy["destination"] | undefined): string {
  return label(FW_MODE, dest ?? "off");
}

export function formatFirewallGranularity(granularity: NetworkPolicy["granularity"] | undefined): string {
  return label(FW_GRANULARITY, granularity ?? "per_device");
}

export function formatFirewallSummary(policy: NetworkPolicy | undefined): string {
  const dest = policy?.destination ?? "off";
  if (dest === "off") return "Off";
  const parts = [formatFirewallMode(dest)];
  if (policy?.add_entries === false) {
    parts.push("DNS entries disabled");
  } else {
    parts.push(formatFirewallGranularity(policy?.granularity));
    if (dest === "enforce" && policy?.confirm_before_answer) {
      parts.push("Confirm before answering");
    }
  }
  return parts.join(" · ");
}

export function assignmentStatusBadge(
  primary: BindingView | undefined,
  additional: readonly BindingView[],
  edgeUnifi: UnifiEdgeStatus | undefined,
): { label: string; tone: string } | null {
  if (primary && primary.state !== "active") {
    return { label: bindingStateLabel(primary.state), tone: "amber" };
  }
  const inactiveAdditional = additional.find((b) => b.state !== "active");
  if (inactiveAdditional) {
    return { label: bindingStateLabel(inactiveAdditional.state), tone: "amber" };
  }
  const hasActiveBinding = primary?.state === "active" || additional.some((b) => b.state === "active");
  if (!hasActiveBinding) return null;
  if (edgeUnifi?.waiting) return { label: "Waiting", tone: "amber" };
  if (edgeUnifi?.state === "expired") return { label: "Assignment expired", tone: "red" };
  if (edgeUnifi?.state === "pending") return { label: "Pending activation", tone: "amber" };
  if (edgeUnifi?.state === "missing") return { label: "Not pushed", tone: "amber" };
  return null;
}

function summarizeNatFault(
  nat: readonly NatRuleView[],
  staleSuffix: string,
  missingNatFamilies: readonly "ipv4"[],
  missingHelperFamilies: readonly ("ipv4" | "ipv6")[],
): NetworkProtectionSummary | null {
  const faultStates: ReadonlyArray<[NatStateValue, string, string]> = [
    ["conflict", "Conflict", "red"],
    ["failed", "Failed", "red"],
    ["unsupported", "Unsupported", "red"],
    ["missing", "Missing", "red"],
    ["no_target", "No target", "amber"],
    ["cleanup_pending", "Cleanup pending", "amber"],
  ];
  for (const [state, label, tone] of faultStates) {
    if (nat.some((n) => n.state === state)) {
      return {
        label: label + staleSuffix,
        tone,
        verified: false,
        needsAttention: true,
        missingNatFamilies,
        missingHelperFamilies,
        helperIssue: null,
      };
    }
  }
  return null;
}

type HelperFamilyEntry = NonNullable<NonNullable<PolicyRow["status"]>["families"]>[number];

function isHelperDnsFailure(dns: string | undefined): boolean {
  return dns === "missing" || dns === "unavailable";
}

/** `redirect_after_sign_in`: as `redirect`, but UniFi answers guests who haven't signed in yet. */
function isRedirected(dns: string | undefined): boolean {
  return dns === "redirect" || dns === "redirect_after_sign_in";
}

function checkIpv4HelperDns(v4: HelperFamilyEntry | undefined): {
  missing: boolean;
  failed: boolean;
  issue: string | null;
} {
  if (isRedirected(v4?.dns)) return { missing: false, failed: false, issue: null };
  if (isHelperDnsFailure(v4?.dns)) {
    return {
      missing: true,
      failed: true,
      issue: v4?.dns_reason ?? `IPv4 DNS helper verification is ${dnsStateLabel(v4?.dns).toLowerCase()}.`,
    };
  }
  return { missing: true, failed: false, issue: null };
}

/** IPv6 DNS is always rejected, so that a client can't skip Picket over IPv6. */
function checkIpv6HelperDns(v6: HelperFamilyEntry | undefined): { missing: boolean; failed: boolean; issue: string | null } {
  if (v6?.dns === "reject") return { missing: false, failed: false, issue: null };
  if (!v6) {
    return { missing: true, failed: false, issue: "Gateway helper did not report IPv6 DNS rejection status." };
  }
  const actual = dnsStateLabel(v6.dns).toLowerCase();
  const failed = isHelperDnsFailure(v6.dns);
  const fallback = failed
    ? `IPv6 DNS rejection could not be verified (${actual}).`
    : `IPv6 DNS is ${actual} instead of rejected at the gateway.`;
  return { missing: true, failed, issue: v6.dns_reason ?? fallback };
}

function checkHelperDestination(
  families: readonly HelperFamilyEntry[],
  effectiveDestination: NetworkPolicy["destination"],
): { destProblem: boolean; issue: string | null } {
  if (effectiveDestination === "off") return { destProblem: false, issue: null };
  const badDest = families.find(
    (f) => f.destination === "no_block" || f.destination === "partial" || f.destination === "unavailable",
  );
  if (badDest) {
    return {
      destProblem: true,
      issue:
        badDest.destination_reason ??
        `${(badDest.family ?? "ipv4").toUpperCase()} destination firewall is ${destinationStateLabel(badDest.destination).toLowerCase()}.`,
    };
  }
  return { destProblem: families.length === 0, issue: null };
}

function checkHelperVerification(
  policyRow: PolicyRow,
  effectiveDestination: NetworkPolicy["destination"],
): {
  missingHelperFamilies: ("ipv4" | "ipv6")[];
  helperFailed: boolean;
  helperIssue: string | null;
  destProblem: boolean;
} {
  const status = policyRow.status;
  if (!status) {
    return {
      missingHelperFamilies: policyRow.redirect ? ["ipv4", "ipv6"] : [],
      helperFailed: false,
      helperIssue: policyRow.redirect
        ? "No matching gateway helper verification report yet for this configuration."
        : null,
      destProblem: effectiveDestination !== "off",
    };
  }
  if (status.ingress_reason) {
    return {
      missingHelperFamilies: [],
      helperFailed: true,
      helperIssue: status.ingress_reason,
      destProblem: effectiveDestination !== "off",
    };
  }
  const families = status.families ?? [];
  const missingHelperFamilies: ("ipv4" | "ipv6")[] = [];
  let helperFailed = false;
  let helperIssue: string | null = null;

  if (policyRow.redirect) {
    const v4Check = checkIpv4HelperDns(families.find((f) => f.family === "ipv4"));
    if (v4Check.missing) missingHelperFamilies.push("ipv4");
    helperFailed ||= v4Check.failed;
    helperIssue ??= v4Check.issue;

    const v6Check = checkIpv6HelperDns(families.find((f) => f.family === "ipv6"));
    if (v6Check.missing) missingHelperFamilies.push("ipv6");
    helperFailed ||= v6Check.failed;
    helperIssue ??= v6Check.issue;
  }

  const dest = checkHelperDestination(families, effectiveDestination);
  helperIssue ??= dest.issue;
  return { missingHelperFamilies, helperFailed, helperIssue, destProblem: dest.destProblem };
}

function makeProtectionSummary(
  label: string,
  tone: string,
  opts: Partial<Omit<NetworkProtectionSummary, "label" | "tone">> = {},
): NetworkProtectionSummary {
  return {
    label,
    tone,
    verified: opts.verified ?? false,
    needsAttention: opts.needsAttention ?? false,
    missingNatFamilies: opts.missingNatFamilies ?? [],
    missingHelperFamilies: opts.missingHelperFamilies ?? [],
    helperIssue: opts.helperIssue ?? null,
    ...(opts.loading && { loading: true }),
  };
}

function pendingNatLabel(nat: readonly NatRuleView[]): string {
  return nat.some((n) => n.state === "accepted") ? "Accepted (unverified)" : "Pending";
}

/** What a gateway says of every guest network with a sign-in portal. It adds to this, or says something else, only when something is wrong. */
const AFTER_SIGN_IN_REASON = "UniFi's own resolver answers guests who haven't signed in at the hotspot portal";

function summarizeRedirectVerification(
  policyRow: PolicyRow,
  stale: boolean,
  staleSuffix: string,
  missingNatFamilies: readonly "ipv4"[],
  helper: ReturnType<typeof checkHelperVerification>,
): NetworkProtectionSummary {
  const base = {
    needsAttention: true,
    missingNatFamilies,
    missingHelperFamilies: helper.missingHelperFamilies,
    helperIssue: helper.helperIssue,
  };
  if (helper.helperFailed) {
    return makeProtectionSummary("Helper failed" + staleSuffix, "red", base);
  }
  const hasUnverifiedRepair = policyRow.nat.some((n) => n.repaired?.fully_verified === false);
  if (missingNatFamilies.length > 0 || hasUnverifiedRepair) {
    return makeProtectionSummary(pendingNatLabel(policyRow.nat) + staleSuffix, "amber", base);
  }
  if (!policyRow.status) {
    return makeProtectionSummary("Awaiting helper" + staleSuffix, "amber", base);
  }
  if (helper.missingHelperFamilies.length > 0) {
    const onlyIpv6 = helper.missingHelperFamilies.length === 1 && helper.missingHelperFamilies[0] === "ipv6";
    return makeProtectionSummary((onlyIpv6 ? "IPv6 unverified" : "Unverified") + staleSuffix, "amber", base);
  }
  if (helper.destProblem) {
    return makeProtectionSummary("Firewall unverified" + staleSuffix, "amber", base);
  }
  // A redirect that is proven has a reason where some clients can still get past it.
  const incomplete = policyRow.status.families?.find(
    (f) => (f.dns === "redirect" || f.dns === "redirect_after_sign_in") && f.dns_reason && f.dns_reason !== AFTER_SIGN_IN_REASON,
  )?.dns_reason;
  if (incomplete) {
    return makeProtectionSummary("Partly verified" + staleSuffix, "amber", { ...base, helperIssue: incomplete });
  }
  const afterSignIn = policyRow.status.families?.some((f) => f.dns === "redirect_after_sign_in");
  return makeProtectionSummary((afterSignIn ? "Verified after sign-in" : "Verified") + staleSuffix, stale ? "amber" : "green", {
    verified: !stale,
    needsAttention: stale,
  });
}

/** A redirected network needs a verified NAT rule for IPv4; IPv6 has none, as its DNS is rejected. */
function missingNatFamiliesOf(policyRow: PolicyRow): readonly "ipv4"[] {
  const verified = policyRow.nat.some(
    (n) => n.family === "ipv4" && n.state === "verified" && n.repaired?.fully_verified !== false,
  );
  return policyRow.redirect && !verified ? ["ipv4"] : [];
}

/** Why what a gateway last reported isn't current, as a label's ending. */
function staleSuffixOf(unread: boolean, edgeOffline: boolean): string {
  // Nothing has been checked since an offline gateway's last report.
  if (edgeOffline) return " (gateway offline)";
  return unread ? " (stale)" : "";
}

function unredirectedSummary(
  unread: boolean,
  staleSuffix: string,
  missingNatFamilies: readonly "ipv4"[],
  helper: ReturnType<typeof checkHelperVerification>,
): NetworkProtectionSummary {
  if (helper.destProblem) {
    return makeProtectionSummary("Firewall unverified" + staleSuffix, "amber", {
      needsAttention: true,
      missingNatFamilies,
      missingHelperFamilies: helper.missingHelperFamilies,
      helperIssue: helper.helperIssue,
    });
  }
  // That it is off is Core's own setting, whether the gateway is online or not.
  return makeProtectionSummary(unread ? "Off (stale)" : "Off", unread ? "amber" : "gray", { needsAttention: unread });
}

export function networkProtectionSummary(
  policyRow: PolicyRow | undefined,
  opts: { loading: boolean; error: boolean; hasData: boolean; edgeOffline: boolean },
): NetworkProtectionSummary {
  if (opts.loading && !opts.hasData) return makeProtectionSummary("Loading…", "gray", { loading: true });
  if (opts.error && !opts.hasData) {
    return makeProtectionSummary("Unavailable", "red", {
      needsAttention: true,
      helperIssue: "Could not load network policy and verification status.",
    });
  }
  if (!policyRow) return makeProtectionSummary("—", "gray");

  const unread = opts.error && opts.hasData;
  const staleSuffix = staleSuffixOf(unread, opts.edgeOffline);
  const effectiveDestination: NetworkPolicy["destination"] = policyRow.suspended
    ? "off"
    : (policyRow.policy.destination ?? "off");

  const missingNatFamilies = missingNatFamiliesOf(policyRow);
  const helper = checkHelperVerification(policyRow, effectiveDestination);

  const fault = summarizeNatFault(policyRow.nat, staleSuffix, missingNatFamilies, helper.missingHelperFamilies);
  if (fault) return fault;

  if (!policyRow.redirect) {
    // An offline gateway's firewall isn't checked any more, whatever it last reported.
    const destProblem = helper.destProblem || (opts.edgeOffline && effectiveDestination !== "off");
    return unredirectedSummary(unread, staleSuffix, missingNatFamilies, { ...helper, destProblem });
  }

  return summarizeRedirectVerification(policyRow, unread || opts.edgeOffline, staleSuffix, missingNatFamilies, helper);
}

/**
 * Whether the details of a network's DNS protection leave nothing to act on: the gateway reported each part as it
 * should be and added nothing. A state this console doesn't know counts as something to show.
 */
export function protectionDetailsAreFine(policyRow: PolicyRow, protection: NetworkProtectionSummary): boolean {
  if (protection.needsAttention || policyRow.suspended) return false;
  const { status, redirect, nat } = policyRow;
  const firewall = (policyRow.policy.destination ?? "off") !== "off";
  if (!status) return !redirect && !firewall && nat.length === 0;
  const expectedDns = redirect ? { ipv4: "redirect", ipv6: "reject" } : { ipv4: "off", ipv6: "off" };
  return (
    Boolean(policyRow.status_at) &&
    !status.ingress_reason &&
    (["ipv4", "ipv6"] as const).every((family) => {
      const reported = status.families?.find((f) => f.family === family);
      return (
        reported?.dns === expectedDns[family] &&
        reported.destination === (firewall ? "active" : "off") &&
        !reported.dns_reason &&
        !reported.destination_reason
      );
    }) &&
    nat.every((r) => r.state === "verified" && !r.repaired && !r.drift && !r.error && !r.conflicts?.length)
  );
}

export function buildUnifiedNetworkRows(params: {
  networks: readonly NetworkView[];
  networksLoaded: boolean;
  bindings: readonly BindingView[];
  policies: readonly PolicyRow[];
  edgeNames: ReadonlyMap<string, string>;
  edgesLoaded: boolean;
  edgeStatusMap: ReadonlyMap<string, UnifiEdgeStatus>;
}): UnifiedNetworkRow[] {
  const { networks, networksLoaded, bindings, policies, edgeNames, edgesLoaded, edgeStatusMap } = params;
  const networkMap = new Map<string, NetworkView>();
  for (const n of networks) {
    if (!n.id) continue;
    networkMap.set(encodeNetworkKey(n.edge, n.id), n);
  }
  const policyMap = new Map<string, PolicyRow>();
  for (const p of policies) {
    policyMap.set(encodeNetworkKey(p.edge, p.network), p);
  }
  const bindingKeys = new Set<string>();
  for (const b of bindings) {
    bindingKeys.add(encodeNetworkKey(b.edge, b.object));
  }

  const allKeys = new Set<string>([...networkMap.keys(), ...policyMap.keys(), ...bindingKeys]);
  const rows: UnifiedNetworkRow[] = [];

  for (const key of allKeys) {
    const parsed = decodeNetworkKey(key);
    if (!parsed) continue;
    const { edge, networkId } = parsed;
    const network = networkMap.get(key);
    const policyRow = policyMap.get(key);
    const primary = primaryBindingOf(bindings, edge, networkId);
    const additional = additionalBindingsOf(bindings, edge, networkId);
    const renamedBinding = primary?.renamed ? primary : additional.find((b) => b.renamed);
    const name =
      network?.name ||
      policyRow?.name ||
      primary?.name ||
      primary?.name_at_bind ||
      additional[0]?.name ||
      additional[0]?.name_at_bind ||
      networkId;
    const edgeUnifi = edgeStatusMap.get(edge);
    const gatewayLabel = edgeNames.get(edge) || edgeUnifi?.name || edge;
    const gatewayRemoved = edgesLoaded && !edgeNames.has(edge);

    rows.push({
      key,
      edge,
      networkId,
      name,
      renamed: Boolean(renamedBinding),
      originalName: renamedBinding?.name_at_bind ?? null,
      network,
      networkAbsent: networksLoaded && !network,
      policyRow,
      primary,
      additional,
      edgeUnifi,
      gatewayLabel,
      gatewayRemoved,
    });
  }

  return rows;
}

export function networkRowNeedsAttention(
  row: UnifiedNetworkRow,
  protection: NetworkProtectionSummary,
): boolean {
  if (row.networkAbsent || row.gatewayRemoved) return true;
  if (row.primary && row.primary.state !== "active") return true;
  if (row.additional.some((b) => b.state !== "active")) return true;
  if (row.policyRow?.suspended) return true;
  const hasActiveBinding = row.primary?.state === "active" || row.additional.some((b) => b.state === "active");
  if (
    row.edgeUnifi &&
    (!row.edgeUnifi.ready ||
      Boolean(row.edgeUnifi.waiting) ||
      (hasActiveBinding && (row.edgeUnifi.state === "expired" || row.edgeUnifi.state === "missing")))
  ) {
    return true;
  }
  return protection.needsAttention;
}

export function networkSearchTokens(
  row: UnifiedNetworkRow,
  profiles: readonly ProfileDef[],
  protection: NetworkProtectionSummary,
): string[] {
  const statusBadge = assignmentStatusBadge(row.primary, row.additional, row.edgeUnifi);
  const tokens: Array<string | undefined | null> = [
    row.name,
    row.originalName,
    row.renamed ? "renamed" : null,
    row.networkId,
    row.network?.vlan != null ? `vlan ${row.network.vlan}` : null,
    row.network?.purpose,
    row.gatewayLabel,
    row.edge,
    row.gatewayRemoved ? "removed gateway" : null,
    row.networkAbsent ? "missing inventory cleanup" : null,
    row.primary?.profile,
    row.primary ? profileDisplayName(profiles, row.primary.profile) : "Unmanaged",
    statusBadge?.label,
    row.policyRow?.suspended ? "Suspended" : null,
    protection.label,
    ...(row.network?.subnets ?? []),
  ];
  for (const b of row.additional) {
    tokens.push(b.profile, profileDisplayName(profiles, b.profile), bindingStateLabel(b.state));
  }
  return tokens.filter((v): v is string => typeof v === "string" && v.length > 0);
}

function profileSortRank(primary: BindingView | undefined): string {
  if (!primary) return "0";
  return primary.profile === NONE_PROFILE ? "1" : "2";
}

export function displayedProfileSortKey(
  row: UnifiedNetworkRow,
  profiles: readonly ProfileDef[],
  bindingsUnavailable: boolean,
): string {
  if (bindingsUnavailable) return "";
  const base = row.primary ? profileDisplayName(profiles, row.primary.profile) : "Unmanaged";
  const badge = assignmentStatusBadge(row.primary, row.additional, row.edgeUnifi);
  const rank = profileSortRank(row.primary);
  return `${rank}:${base.toLowerCase()}:${badge?.label.toLowerCase() ?? ""}`;
}

export function displayedFirewallText(
  policyRow: PolicyRow | undefined,
  opts: { loading: boolean; error: boolean; hasData: boolean },
): string {
  if (opts.loading && !opts.hasData) return "Loading…";
  if (opts.error && !opts.hasData) return "Unavailable";
  if (!policyRow) return "—";
  const base = formatFirewallMode(policyRow.policy.destination);
  const suffix = policyRow.suspended ? " (Suspended)" : "";
  const stale = opts.error && opts.hasData ? " (stale)" : "";
  return base + suffix + stale;
}

export function compareUnifiedNetworkRows(
  a: UnifiedNetworkRow,
  b: UnifiedNetworkRow,
  sort: NetworkSortState,
  ctx: {
    profiles: readonly ProfileDef[];
    bindingsUnavailable: boolean;
    policyState: { loading: boolean; error: boolean; hasData: boolean };
    protections: ReadonlyMap<string, NetworkProtectionSummary>;
  },
): number {
  let cmp = 0;
  switch (sort.column) {
    case "network":
      cmp = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
      break;
    case "gateway":
      cmp = a.gatewayLabel.localeCompare(b.gatewayLabel, undefined, { numeric: true, sensitivity: "base" });
      break;
    case "profile":
      cmp = displayedProfileSortKey(a, ctx.profiles, ctx.bindingsUnavailable).localeCompare(
        displayedProfileSortKey(b, ctx.profiles, ctx.bindingsUnavailable),
        undefined,
        { numeric: true, sensitivity: "base" },
      );
      break;
    case "firewall":
      cmp = displayedFirewallText(a.policyRow, ctx.policyState).localeCompare(
        displayedFirewallText(b.policyRow, ctx.policyState),
        undefined,
        { sensitivity: "base" },
      );
      break;
    case "redirect":
      cmp = (ctx.protections.get(a.key)?.label ?? "—").localeCompare(
        ctx.protections.get(b.key)?.label ?? "—",
        undefined,
        { sensitivity: "base" },
      );
      break;
  }
  if (cmp === 0) {
    cmp = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
  }
  if (cmp === 0) {
    cmp = a.key.localeCompare(b.key);
  }
  return sort.desc ? -cmp : cmp;
}
