/** How a query can end: its name and colours, the same in charts, filters and lists. */
export const DECISIONS = [
  { id: "allow", label: "Allowed", colour: "green", bar: "green", field: "allowed" },
  { id: "block", label: "Blocked", colour: "red", bar: "coral", field: "blocked" },
  { id: "refused", label: "Refused", colour: "amber", bar: "gold", field: "refused" },
  { id: "servfail", label: "Failed", colour: "violet", bar: "violet", field: "failed" },
  { id: "rewrite", label: "Rewritten", colour: "blue", bar: "blue-fill", field: "rewritten" },
] as const;

export const decisionColours: Record<string, string> = Object.fromEntries(
  DECISIONS.map(({ label, colour }) => [label, colour]),
);
