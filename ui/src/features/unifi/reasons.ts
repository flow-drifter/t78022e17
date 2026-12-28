/** Labels for the decision supplied by Core. A profile name or membership cannot establish access here. */
const REASONS: Record<string, string> = {
  network_profile: "Set on the network", group_profile: "Set on the device",
  groups_include_network: "Set on the device and its network",
  device_tag: "Set on the device", routed_network: "Set on the routed network", network_unassigned: "No network profile",
  default_none: "No default profile",
  group_conflict: "Several profiles of its own", tag_conflict: "Several profiles of its own", device_untagged: "No profile",
  pending_adoption: "Pending adoption", adoption_unknown: "Adoption unverified", unknown_network: "Unknown network",
  unresolved_identity: "Unverified identity", assignment_expired: "Assignment expired", assignment_missing: "No verified assignment",
  unknown_source: "The UniFi inventory doesn’t place this device",
  named_network: "Named profile permitted by the network",
  named_group: "Named profile allowed for the client",
  named_tag: "Named profile allowed for the device",
  named_not_permitted: "Named profile refused",
  shared_resolver: "A shared resolver cannot use the gateway’s DNS access",
  gateway_unverified: "Could not verify that the gateway originated this query",
  not_recorded: "Selection reason not recorded",
};

export function assignmentReason(value: string): string {
  return Object.hasOwn(REASONS, value) ? REASONS[value] ?? value : value;
}

/** Whether a controller read or write failed because UniFi refused the API key. */
export const keyRefused = (error: { code?: string } | null | undefined) => error?.code === "unauthorized" || error?.code === "forbidden";
export const NEW_KEY = "Replace the API key with a new one of a UniFi admin.";
