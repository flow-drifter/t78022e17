/** Labels for the decision supplied by Core. A profile name or membership cannot establish access here. */
const REASONS: Record<string, string> = {
  network_profile: "Network profile", group_profile: "Client group", groups_include_network: "Network profile among group grants",
  device_tag: "Device tag", routed_network: "Trusted routed network", network_unassigned: "No network profile",
  group_conflict: "Conflicting client groups", tag_conflict: "Conflicting device tags", device_untagged: "No mapped device tag",
  pending_adoption: "Pending adoption", adoption_unknown: "Adoption unverified", unknown_network: "Unknown network",
  unresolved_identity: "Unverified identity", assignment_expired: "Assignment expired", assignment_missing: "No verified assignment",
  unknown_source: "The UniFi inventory doesn’t place this device",
  named_network: "Named profile permitted by the network",
  named_group: "Named profile permitted by a client group",
  named_tag: "Named profile permitted by a device tag",
  named_not_permitted: "Named profile refused",
  shared_resolver: "A shared resolver cannot use the gateway’s DNS access",
  gateway_unverified: "Could not verify that the gateway originated this query",
};

export function assignmentReason(value: string): string {
  return Object.hasOwn(REASONS, value) ? REASONS[value] ?? value : value;
}

/** Whether a controller read or write failed because UniFi refused the API key. */
export const keyRefused = (error: { code?: string } | null | undefined) => error?.code === "unauthorized" || error?.code === "forbidden";
export const NEW_KEY = "Replace the API key with a new one of a UniFi admin.";
