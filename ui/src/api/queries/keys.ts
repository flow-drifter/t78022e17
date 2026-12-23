// Query keys: arrays whose first element names the resource; the UI WebSocket invalidates them
// by prefix (api/events.ts). Every area's hooks take their keys from here.
import type { QueryMeta } from "@tanstack/react-query";
import type { EntityKind } from "../entities";
import type { Window } from "../types";

export const qk = {
  config: (kind: EntityKind) => ["config", kind] as const,
  entity: (kind: EntityKind, id: string) => ["config", kind, "item", id] as const,
  identity: ["identity"] as const,
  account: ["account"] as const,
  recovery: ["instance-recovery"] as const,
  session: ["session"] as const,
  diagnostics: (kind: "core" | "edge", id: string, filter: object) => ["diagnostics", kind, id, filter] as const,
  diagSources: ["diagnostics", "sources"] as const,
  logRecord: (id: string) => ["logs", "item", id] as const,
  allowGrants: (filter: object) => ["allow-grants", filter] as const,
  knownDevices: ["unifi", "known-devices"] as const,
  alertCounts: ["alerts", "counts"] as const,
  attention: ["attention"] as const,
  settings: ["settings"] as const,
  issues: ["config", "issues"] as const,
  changes: ["config", "changes"] as const,
  /** Under `references`, which every configuration change reads again. */
  feedUses: (id: string) => ["references", "feed-uses", id] as const,
  references: (kind: string, id: string) => ["references", kind, id] as const,
  secrets: ["config", "secrets"] as const,
  sqsQueueStatuses: ["sqs-queues", "status"] as const,
  sqsQueueStatus: (id: string) => ["sqs-queues", id, "status"] as const,
  edges: ["edges"] as const,
  edgeStatus: (id: string) => ["edges", id, "status"] as const,
  edgeConfig: (id: string) => ["edges", id, "config"] as const,
  pending: ["edges", "pending"] as const,
  alerts: (filter: object) => ["alerts", filter] as const,
  alert: (id: number | string) => ["alerts", "item", String(id)] as const,
  /** Core's catalogue of alert kinds: outside the `alerts` prefix, as no alert event changes it. */
  alertKinds: ["alert-kinds"] as const,
  /**
   * An alert's evidence (up to alerts.evidence_per_alert copies and their answers' wires): outside
   * the `alerts` prefix, so the alert events that refresh alert views never download it again; the
   * alert's page reads it again for its own alert's events (features/alerts/evidence-data.ts).
   */
  alertEvidence: (id: number | string) => ["alert-evidence", String(id)] as const,
  alertEvidenceCopy: (id: number | string, record: string) => ["alert-evidence", String(id), "copy", record] as const,
  /** `GET temp-allows` per state, edge and device: `[…, state, edge, device]` (features/temporary-allows). */
  tempAllows: ["temp-allows"] as const,
  /** `GET query-summary`, a device's or a profile's view: `[…, subject, window, edge]` (features/devices/activity.tsx). */
  querySummary: ["query-summary"] as const,
  /** `GET dnssec/results` per outcome, and `GET dnssec/queue` (features/dnssec). */
  dnssecResults: ["dnssec-results"] as const,
  dnssecQueue: ["dnssec-queue"] as const,
  metrics: (series: string[], window: Window, edge: string) => ["metrics", series.join(","), window, edge] as const,
  metricsRange: (series: readonly string[], from: string, to: string, edge: string) =>
    ["metrics", "range", series.join(","), from, to, edge] as const,
  coverage: ["coverage"] as const,
  queues: (from: string, to: string) => ["queues", from, to] as const,
  logTotalsPrefix: ["logs", "totals"] as const,
  logTotals: (filter: object) => ["logs", "totals", filter] as const,
  logsListPrefix: ["logs", "list"] as const,
  logs: (filter: object) => ["logs", "list", filter] as const,
  devices: (filter: object) => ["devices", filter] as const,
  deviceProtection: (id: string, from: string, to: string, edge = "all") =>
    ["devices", id, "protection", from, to, edge] as const,
  unifiClients: ["unifi", "clients"] as const,
  profileReach: (id: string, from: string, to: string, edge = "all") =>
    ["profiles", id, "reach", from, to, edge] as const,
  jobs: ["jobs"] as const,
  browserLists: ["browser-lists"] as const,
  browserExtension: ["browser-extension"] as const,
  bundleStatus: ["bundles", "status"] as const,
  bundle: (id: string, part: string) => ["bundles", id, part] as const,
  bundleRewritePrecedence: (params: object) => ["bundles", "rewrite-precedence", params] as const,
  downloadModules: ["modules", "download"] as const,
  lookupModules: ["modules", "lookup"] as const,
  upstreamPresets: ["upstream-presets"] as const,
  upstreamGroupPresets: ["upstream-group-presets"] as const,
  upstreamResolved: (id: string) => ["config", "upstreams", "resolved", id] as const,
  upstreamGroupResolved: (id: string) => ["config", "upstream-groups", "resolved", id] as const,
  upstreamHealth: (id: string, sender: string) => ["upstreams", id, "health", sender] as const,
  upstreamGroupHealth: (id: string, sender: string) => ["upstream-groups", id, "health", sender] as const,
  lookupProviderStatuses: ["lookup-providers", "status"] as const,
  lookupProviderStatus: (id: string) => ["lookup-providers", id, "status"] as const,
  lookupProviderResolved: (id: string) => ["config", "lookup-providers", "resolved", id] as const,
  lookupProviderLogs: (id: string) => ["lookup-providers", id, "logs"] as const,
  profileLookupScopes: (id: string) => ["profiles", id, "lookup-scopes"] as const,
  presets: ["feed-presets"] as const,
  providerResolved: (id: string) => ["config", "feed-providers", "resolved", id] as const,
  providerStatus: ["feed-providers", "status"] as const,
  provider: (id: string, part: string) => ["feed-providers", id, part] as const,
  review: ["feed-providers", "review"] as const,
  feedStatus: ["feeds", "status"] as const,
  /** Every feed's status with when each read was sent (`useFeedStatusesRead`): under `feedStatus`, so it refreshes with it. */
  feedStatusRead: ["feeds", "status", "read"] as const,
  feedFormats: ["feeds", "formats"] as const,
  feedResolved: (id: string) => ["config", "feeds", "resolved", id] as const,
  feed: (id: string, part: string) => ["feeds", id, part] as const,
  /**
   * A manual feed's file (up to the download cap): outside the `feeds` prefix, so the events and
   * invalidations that refresh feed views never download it again; the editor decides.
   */
  manualFile: (id: string) => ["manual-file", id] as const,
  safety_findings_by_reference: ["safety_findings_by_reference"] as const,
  trialResults: ["trial-results"] as const,
};

/**
 * Query meta (`meta: READ_ON_OPEN`) for a query read once more when the event socket first opens
 * whatever events do (api/events.ts; what events keep fresh reads then too, `keptByEvents`, and a
 * reconnect reads everything): core's identity, whose version the page compares with the one it
 * loaded with (app-shell.tsx). A read still out when the socket opens lands, and one more follows.
 */
export const READ_ON_OPEN: QueryMeta = { readOnOpen: true };
