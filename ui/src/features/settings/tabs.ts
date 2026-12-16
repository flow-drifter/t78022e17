// Apart from the page and its model: the addresses (lib/addresses.ts) are in the first chunk.

/** The tabs of Settings, in order. The first is the bare address. */
export const SETTINGS_TABS = [
  { id: "identity", label: "Identity" },
  { id: "web", label: "Access" },
  { id: "password", label: "Password" },
  { id: "retention", label: "Retention" },
  { id: "alerts", label: "Alerts" },
  { id: "dnssec", label: "Audits" },
  { id: "feeds", label: "Downloads and lookups" },
  { id: "export", label: "Backup and recovery" },
] as const;

export type SettingsTab = (typeof SETTINGS_TABS)[number]["id"];

export const tabLabel = (id: SettingsTab): string => SETTINGS_TABS.find((t) => t.id === id)?.label ?? id;
