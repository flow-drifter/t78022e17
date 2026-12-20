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

export interface RecordedRestartNotice {
  startedAt: string | null;
  immediateHostUrl: string | null;
  reconnectUrl: string | null;
  restartPaths: readonly string[];
}

interface StoreEntry {
  notice: RecordedRestartNotice | null;
  listeners: Set<() => void>;
}

const restartStores = new WeakMap<QueryClient, StoreEntry>();

function getStore(qc: QueryClient): StoreEntry {
  let entry = restartStores.get(qc);
  if (!entry) {
    entry = { notice: null, listeners: new Set() };
    restartStores.set(qc, entry);
  }
  return entry;
}

export function recordSavedRestartGuidance(
  qc: QueryClient,
  startedAt: string | null | undefined,
  update: {
    immediateHostUrl?: string | null;
    reconnectUrl?: string | null;
    restartPaths?: readonly string[];
  },
) {
  const entry = getStore(qc);
  const runKey = startedAt ?? null;
  const prev = entry.notice && entry.notice.startedAt === runKey ? entry.notice : null;
  const mergedPaths = new Set<string>(prev?.restartPaths ?? []);
  for (const p of update.restartPaths ?? []) {
    if (RESTART_SETTING_PATHS.has(p)) mergedPaths.add(p);
  }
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
  if (!entry.notice) return;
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
    const port = u.port ? Number(u.port) : u.protocol === "http:" ? 80 : 443;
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

/**
 * Combines authoritative running-state diffs from `GET /identity` with session-recorded restart
 * edits (scoped to `identity.started_at`) so restart guidance and copyable reconnect URLs stay
 * visible across return visits before Core restarts and clear automatically after restart.
 */
export function computePendingRestartSummary(
  view: SettingsView,
  identity: IdentityInfo | undefined,
  recorded: RecordedRestartNotice | null,
  fallbackReconnectUrl?: string | null,
): PendingRestartSummary {
  const pending = new Set<string>(recorded?.restartPaths ?? []);
  const s = view.settings;
  const savedTls = s.web?.tls ?? "managed";
  const savedDownloadsPort = s.downloads?.port ?? corePortDefaults.downloads;
  const savedDownloadsHttp = s.downloads?.http_port ?? null;
  const savedEdgePort = s.edge_api?.port ?? corePortDefaults.edge_api;
  const savedMetricsEnabled = Boolean(s.metrics?.enabled);
  const savedMetricsPort = s.metrics?.port ?? corePortDefaults.metrics;

  if (identity) {
    if (identity.plain_http !== (savedTls === "off")) {
      pending.add("web.tls");
    }
    const runningDownloads = parseUrlPort(identity.services.downloads);
    if (runningDownloads) {
      if (runningDownloads.port !== savedDownloadsPort) pending.add("downloads.port");
      if ((runningDownloads.protocol === "http:") !== (savedTls === "off")) pending.add("web.tls");
    }
    const runningDownloadsHttp = parseUrlPort(identity.services.downloads_http);
    if ((runningDownloadsHttp?.port ?? null) !== savedDownloadsHttp) {
      pending.add("downloads.http_port");
    }
    const runningEdge = parseUrlPort(identity.services.edge_api);
    if (runningEdge && runningEdge.port !== savedEdgePort) {
      pending.add("edge_api.port");
    }
    const runningMetrics = parseUrlPort(identity.services.metrics);
    const runningMetricsEnabled = runningMetrics !== null;
    if (runningMetricsEnabled !== savedMetricsEnabled) {
      pending.add("metrics.enabled");
    } else if (runningMetricsEnabled && savedMetricsEnabled && runningMetrics.port !== savedMetricsPort) {
      pending.add("metrics.port");
    }
  }

  const pendingPaths = [...pending];
  const webTlsPending =
    pending.has("web.tls") || pending.has("web.cert_file") || pending.has("web.key_file");
  const webPortPending = pending.has("web.port");
  const webBindPending = pending.has("web.bind");
  const downloadsPending =
    pending.has("downloads.port") || pending.has("downloads.bind") || pending.has("downloads.http_port");
  const edgeApiPending = pending.has("edge_api.port") || pending.has("edge_api.bind");
  const metricsPending =
    pending.has("metrics.enabled") || pending.has("metrics.port") || pending.has("metrics.bind");

  const reconnectUrl =
    recorded?.reconnectUrl ?? ((webTlsPending || webPortPending) ? (fallbackReconnectUrl ?? null) : null);

  return {
    pendingPaths,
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
