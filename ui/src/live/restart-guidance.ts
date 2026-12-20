import { useSyncExternalStore } from "react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import type { IdentityInfo, SettingsView } from "@/api/types";
import { corePortDefaults } from "./defaults";

/**
 * Every Core setting path marked `x-picket.applies = "restart"` in `ui/src/api/openapi.json`
 * (verified against OpenAPI in `administration.test.tsx`).
 */
export const RESTART_SETTING_PATHS: ReadonlySet<string> = new Set([
  "web.port",
  "web.bind",
  "web.tls",
  "web.cert_file",
  "web.key_file",
  "downloads.port",
  "downloads.bind",
  "downloads.http_port",
  "metrics.enabled",
  "metrics.port",
  "metrics.bind",
  "edge_api.port",
  "edge_api.bind",
]);

/**
 * Returns whether changing `path` requires a Core restart given previous and next `metrics.enabled`.
 * Editing `metrics.port` or `metrics.bind` while metrics stay disabled (including a stored port 0)
 * does not require a restart.
 */
export function settingRequiresRestart(
  path: string,
  prevMetricsEnabled: boolean,
  nextMetricsEnabled: boolean,
): boolean {
  if (!RESTART_SETTING_PATHS.has(path)) return false;
  if ((path === "metrics.port" || path === "metrics.bind") && !prevMetricsEnabled && !nextMetricsEnabled) {
    return false;
  }
  return true;
}

export interface RestartSettingChange {
  path: string;
  before: unknown;
  after: unknown;
}

export interface RecordedRestartNotice {
  startedAt: string | null;
  immediateHostUrl: string | null;
  reconnectUrl: string | null;
  restartPaths: readonly string[];
}

interface StoreEntry {
  startedAt: string | null;
  baselines: Record<string, string>;
  notice: RecordedRestartNotice | null;
  listeners: Set<() => void>;
}

const restartStores = new WeakMap<QueryClient, StoreEntry>();

function getStore(qc: QueryClient): StoreEntry {
  let entry = restartStores.get(qc);
  if (!entry) {
    entry = { startedAt: null, baselines: {}, notice: null, listeners: new Set() };
    restartStores.set(qc, entry);
  }
  return entry;
}

function normalizeBaselineValue(value: unknown): string {
  return JSON.stringify(value ?? null);
}

function applyRestartPathUpdates(
  mergedPaths: Set<string>,
  baselines: Record<string, string>,
  restartPaths: readonly string[] | undefined,
  changes: readonly RestartSettingChange[] | undefined,
) {
  for (const p of restartPaths ?? []) {
    if (RESTART_SETTING_PATHS.has(p)) mergedPaths.add(p);
  }
  for (const { path, before, after } of changes ?? []) {
    if (!RESTART_SETTING_PATHS.has(path)) continue;
    if (!Object.hasOwn(baselines, path)) {
      baselines[path] = normalizeBaselineValue(before);
    }
    if (normalizeBaselineValue(after) === baselines[path]) {
      mergedPaths.delete(path);
    } else {
      mergedPaths.add(path);
    }
  }
}

export function recordSavedRestartGuidance(
  qc: QueryClient,
  startedAt: string | null | undefined,
  update: {
    immediateHostUrl?: string | null;
    reconnectUrl?: string | null;
    restartPaths?: readonly string[];
    changes?: readonly RestartSettingChange[];
  },
) {
  const entry = getStore(qc);
  const runKey = startedAt ?? null;
  const sameRun = entry.startedAt === runKey;
  if (!sameRun) {
    entry.startedAt = runKey;
    entry.baselines = {};
  }
  const prev = sameRun ? entry.notice : null;
  const mergedPaths = new Set<string>(prev?.restartPaths ?? []);
  applyRestartPathUpdates(mergedPaths, entry.baselines, update.restartPaths, update.changes);
  const immediateHostUrl =
    update.immediateHostUrl === undefined ? (prev?.immediateHostUrl ?? null) : update.immediateHostUrl;
  const reconnectUrl = update.reconnectUrl === undefined ? (prev?.reconnectUrl ?? null) : update.reconnectUrl;
  entry.notice =
    immediateHostUrl || reconnectUrl || mergedPaths.size > 0
      ? {
          startedAt: runKey,
          immediateHostUrl,
          reconnectUrl,
          restartPaths: [...mergedPaths],
        }
      : null;
  for (const listener of entry.listeners) listener();
}

export function clearRecordedRestartGuidance(qc: QueryClient) {
  const entry = getStore(qc);
  if (!entry.notice && Object.keys(entry.baselines).length === 0) return;
  entry.baselines = {};
  entry.notice = null;
  for (const listener of entry.listeners) listener();
}

export function useRecordedRestartGuidance(startedAt: string | null | undefined): RecordedRestartNotice | null {
  const qc = useQueryClient();
  const entry = getStore(qc);
  const raw = useSyncExternalStore(
    (cb) => {
      entry.listeners.add(cb);
      return () => {
        entry.listeners.delete(cb);
      };
    },
    () => entry.notice,
    () => null,
  );
  if (!raw) return null;
  const runKey = startedAt ?? null;
  if (raw.startedAt !== null && runKey !== null && raw.startedAt !== runKey) return null;
  return raw;
}

function parseUrlPort(raw: string | null | undefined): { protocol: string; port: number } | null {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    const defaultPort = u.protocol === "http:" ? 80 : 443;
    const port = u.port ? Number(u.port) : defaultPort;
    return Number.isInteger(port) && port >= 1 && port <= 65535 ? { protocol: u.protocol, port } : null;
  } catch {
    return null;
  }
}

export interface PendingRestartSummary {
  pendingPaths: string[];
  webTlsPending: boolean;
  webPortPending: boolean;
  webBindPending: boolean;
  downloadsPending: boolean;
  edgeApiPending: boolean;
  metricsPending: boolean;
  immediateHostUrl: string | null;
  reconnectUrl: string | null;
}

function addIdentityListenerDiffs(
  pending: Set<string>,
  s: SettingsView["settings"],
  identity: IdentityInfo,
) {
  const savedTls = s.web?.tls ?? "managed";
  if (identity.plain_http !== (savedTls === "off")) {
    pending.add("web.tls");
  }
  // Core populates `identity.services.downloads` with `downloads.public_url` when configured,
  // which reflects the live setting rather than the running listener port.
  const hasPublicDownloadsUrl = Boolean(s.downloads?.public_url?.trim());
  const savedDownloadsPort = s.downloads?.port ?? corePortDefaults.downloads;
  const runningDownloads = hasPublicDownloadsUrl ? null : parseUrlPort(identity.services.downloads);
  if (runningDownloads && runningDownloads.port !== savedDownloadsPort) {
    pending.add("downloads.port");
  }
  const runningDownloadsHttp = parseUrlPort(identity.services.downloads_http);
  if ((runningDownloadsHttp?.port ?? null) !== (s.downloads?.http_port ?? null)) {
    pending.add("downloads.http_port");
  }
  const runningEdge = parseUrlPort(identity.services.edge_api);
  if (runningEdge && runningEdge.port !== (s.edge_api?.port ?? corePortDefaults.edge_api)) {
    pending.add("edge_api.port");
  }
}

function addIdentityMetricsDiffs(
  pending: Set<string>,
  s: SettingsView["settings"],
  identity: IdentityInfo,
) {
  const savedMetricsEnabled = Boolean(s.metrics?.enabled);
  const runningMetrics = parseUrlPort(identity.services.metrics);
  const runningMetricsEnabled = runningMetrics !== null;
  if (runningMetricsEnabled !== savedMetricsEnabled) {
    pending.add("metrics.enabled");
    return;
  }
  const savedMetricsPort = s.metrics?.port ?? corePortDefaults.metrics;
  if (runningMetrics && runningMetrics.port !== savedMetricsPort) {
    pending.add("metrics.port");
  }
}

function hasAnyPath(pending: ReadonlySet<string>, paths: readonly string[]): boolean {
  return paths.some((p) => pending.has(p));
}

/**
 * Combines authoritative running-state diffs from `GET /identity` with session-recorded restart
 * edits (scoped to `identity.started_at`) so restart guidance and copyable reconnect URLs stay
 * visible across return visits before Core restarts and clear automatically after restart or revert.
 */
export function computePendingRestartSummary(
  view: SettingsView,
  identity: IdentityInfo | undefined,
  recorded: RecordedRestartNotice | null,
  fallbackReconnectUrl?: string | null,
): PendingRestartSummary {
  const pending = new Set<string>(recorded?.restartPaths ?? []);
  if (identity) {
    addIdentityListenerDiffs(pending, view.settings, identity);
    addIdentityMetricsDiffs(pending, view.settings, identity);
  }
  const webTlsPending = hasAnyPath(pending, ["web.tls", "web.cert_file", "web.key_file"]);
  const webPortPending = pending.has("web.port");
  const webBindPending = pending.has("web.bind");
  const downloadsPending = hasAnyPath(pending, ["downloads.port", "downloads.bind", "downloads.http_port"]);
  const edgeApiPending = hasAnyPath(pending, ["edge_api.port", "edge_api.bind"]);
  const metricsPending = hasAnyPath(pending, ["metrics.enabled", "metrics.port", "metrics.bind"]);
  const reconnectUrl =
    recorded?.reconnectUrl ?? (webTlsPending || webPortPending ? (fallbackReconnectUrl ?? null) : null);

  return {
    pendingPaths: [...pending],
    webTlsPending,
    webPortPending,
    webBindPending,
    downloadsPending,
    edgeApiPending,
    metricsPending,
    immediateHostUrl: recorded?.immediateHostUrl ?? null,
    reconnectUrl,
  };
}
