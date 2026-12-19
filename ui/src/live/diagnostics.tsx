import { useCallback, useMemo, useState } from "react";
import { Download } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { client, download, unwrap } from "@/api/http";
import { useEdges } from "@/api/queries/edges";
import { qk } from "@/api/queries/keys";
import { usePagedList } from "@/api/queries/paged";
import type { DiagPage, EdgeDiagPage, EdgeView } from "@/api/types";
import {
  PROCESSES,
  SEVERITIES,
  WINDOWS,
  WINDOW_SECONDS,
  type DiagWindow,
  type EdgeProcess,
  type Severity,
} from "@/features/diagnostics/search";
import { escapeControl } from "@/lib/text";
import { Choice, ListSearch, Note, Toggle, alertTone, type ChoiceOption } from "../../console/primitives";
import { fmt, type Go, type LiveFilters } from "../../console/routes";
import { capitalise } from "../../console/table";
import { nextTimeRowIndex, timestamp } from "../../console/time";

const LOG_TONE: Record<string, string> = {
  error: alertTone.critical,
  warn: alertTone.warning,
  info: alertTone.info,
  debug: "muted",
  trace: "muted",
};

const GAP_REASONS: Record<string, string> = {
  dropped: "Older entries are no longer available.",
  restarted: "Entries from before the restart are no longer available.",
  removed: "Older entries have expired under the retention policy.",
};

function gapText(gap: unknown): string | null {
  if (!gap) return null;
  if (typeof gap === "string") return GAP_REASONS[gap] ?? escapeControl(gap);
  if (typeof gap === "object" && "reason" in gap && typeof gap.reason === "string") {
    return GAP_REASONS[gap.reason] ?? escapeControl(gap.reason);
  }
  return "Some older log entries are not available.";
}

function sourceOptionsFor(edges: EdgeView[]): ChoiceOption[] {
  const edgeChoices = edges
    .filter((e): e is typeof e & { id: string } => typeof e.id === "string" && e.id !== "")
    .map((e) => ({ value: e.id, label: escapeControl(e.name || e.id) }));
  return [{ value: "core", label: "Picket Core" }, ...edgeChoices];
}

function DiagnosticsToolbar({
  source,
  edges,
  offline,
  processName,
  windowKey,
  severity,
  follow,
  term,
  exporting,
  onSourceChange,
  onProcessChange,
  onWindowChange,
  onSeverityChange,
  onFollowChange,
  onTermChange,
  onExport,
}: {
  source: string;
  edges: EdgeView[];
  offline: boolean;
  processName: EdgeProcess;
  windowKey: DiagWindow;
  severity: Severity | "all";
  follow: boolean;
  term: string;
  exporting: boolean;
  onSourceChange: (next: string) => void;
  onProcessChange: (next: EdgeProcess) => void;
  onWindowChange: (next: DiagWindow) => void;
  onSeverityChange: (next: Severity | "all") => void;
  onFollowChange: (next: boolean) => void;
  onTermChange: (next: string) => void;
  onExport: () => void;
}) {
  return (
    <div className="log-tools">
      <Choice label="Log source" value={source} options={sourceOptionsFor(edges)} onChange={onSourceChange} />
      {source !== "core" && !offline && (
        <Choice
          label="Gateway process"
          value={processName}
          options={PROCESSES.map((p) => ({ value: p, label: capitalise(p) }))}
          onChange={(next) => onProcessChange(next as EdgeProcess)}
        />
      )}
      {!offline && (
        <>
          <Choice
            label="Log range"
            value={windowKey}
            options={WINDOWS.map((w) => ({ value: w, label: "Last " + w }))}
            onChange={(next) => onWindowChange(next as DiagWindow)}
          />
          <Choice
            label="Minimum severity"
            value={severity}
            options={[
              { value: "all", label: "All severities" },
              ...SEVERITIES.map((s) => ({ value: s, label: capitalise(s) })),
            ]}
            onChange={(next) => onSeverityChange(next as Severity | "all")}
          />
          <Toggle label="Follow" value={follow} onChange={onFollowChange} />
          <ListSearch label="Search logs" value={term} onChange={(e) => onTermChange(e.target.value)} />
          <button
            type="button"
            className="tool"
            title="Download logs"
            aria-label="Download logs"
            disabled={exporting}
            onClick={onExport}
          >
            <Download size={16} />
          </button>
        </>
      )}
    </div>
  );
}

type DiagRow = (DiagPage | EdgeDiagPage)["items"][number];

function pagerSummaryText(rowCount: number, hasNextPage: boolean): string {
  const noun = rowCount === 1 ? "entry" : "entries";
  const suffix = hasNextPage ? " (more available)" : "";
  return `Showing ${fmt(rowCount)} ${noun}${suffix}`;
}

function rowTargetOf(row: DiagRow): string | null {
  if ("target" in row && typeof row.target === "string" && row.target !== "") {
    return escapeControl(row.target);
  }
  return null;
}

function DiagnosticsLogTable({
  source,
  rows,
  gaps,
  error,
  isFetching,
  hasNextPage,
  onRetry,
  onLoadMore,
  go,
}: Readonly<{
  source: string;
  rows: DiagRow[];
  gaps: string[];
  error: unknown;
  isFetching: boolean;
  hasNextPage: boolean;
  onRetry: () => void;
  onLoadMore: () => void;
  go: Go;
}>) {
  const [activeTimeRow, setActiveTimeRow] = useState(0);
  const focusedTimeRow = Math.min(activeTimeRow, Math.max(0, rows.length - 1));
  return (
    <>
      {gaps.length > 0 && (
        <div className="log-gap" aria-live="polite">
          <Note title="Log availability">
            {gaps.map((reason) => (
              <p key={reason}>{reason}</p>
            ))}
          </Note>
        </div>
      )}

      {error != null && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load diagnostics">
            <p>{errorMessage(error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={onRetry}>
                Retry
              </button>
              {source !== "core" && (
                <a className="action secondary" {...go.link("diagnostics", "core", source)}>
                  Search Core logs
                </a>
              )}
            </div>
          </Note>
        </div>
      )}

      <div className="grid-scroll">
        <table aria-label="Diagnostic logs" className="grid log-lines">
          <thead>
            <tr>
              <th>Date and time</th>
              <th>Severity</th>
              <th>Message</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row, rowIndex) => {
              const target = rowTargetOf(row);
              return (
                <tr key={row.id}>
                  <td>
                    {timestamp(row.at, undefined, {
                      tabIndex: rowIndex === focusedTimeRow ? 0 : -1,
                      onFocus: () => setActiveTimeRow(rowIndex),
                      onKeyDown(event) {
                        const targetIndex = nextTimeRowIndex(event.key, rowIndex, rows.length);
                        if (targetIndex < 0 || targetIndex === rowIndex) return;
                        event.preventDefault();
                        setActiveTimeRow(targetIndex);
                        const buttons = event.currentTarget
                          .closest("tbody")
                          ?.querySelectorAll<HTMLButtonElement>(".time-trigger");
                        buttons?.[targetIndex]?.focus();
                      },
                    })}
                  </td>
                  <td className={LOG_TONE[row.severity] ?? "muted"}>{capitalise(row.severity)}</td>
                  <td>
                    {escapeControl(row.text)}
                    {target && <small>{target}</small>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {!isFetching && error == null && rows.length === 0 && (
          <p className="log-empty">No matching log entries.</p>
        )}
        {isFetching && rows.length === 0 && <p className="log-empty">Loading diagnostic logs…</p>}
      </div>

      <footer className="live-pager">
        <output>{pagerSummaryText(rows.length, hasNextPage)}</output>
        {hasNextPage && (
          <button type="button" className="action secondary" disabled={isFetching} onClick={onLoadMore}>
            {isFetching ? "Loading…" : "Load more"}
          </button>
        )}
      </footer>
    </>
  );
}

interface DiagnosticsFilter {
  window: DiagWindow;
  from: string;
  severity: Severity | undefined;
  q: string | undefined;
  process?: EdgeProcess;
}

function fetchDiagnosticsPage(
  source: string,
  filter: DiagnosticsFilter,
  processName: EdgeProcess,
  cursor: string | undefined,
  signal: AbortSignal,
): Promise<DiagPage | EdgeDiagPage> {
  if (source === "core") {
    return unwrap(
      client.GET("/api/ui/v1/diagnostics/core", {
        params: {
          query: {
            from: filter.from,
            limit: 100,
            ...(cursor ? { cursor } : {}),
            ...(filter.severity ? { severity: filter.severity } : {}),
            ...(filter.q ? { q: filter.q } : {}),
          },
        },
        signal,
      }),
    );
  }
  return unwrap(
    client.GET("/api/ui/v1/diagnostics/edges/{id}", {
      params: {
        path: { id: source },
        query: {
          from: filter.from,
          limit: 100,
          process: processName,
          ...(cursor ? { cursor } : {}),
          ...(filter.severity ? { severity: filter.severity } : {}),
          ...(filter.q ? { q: filter.q } : {}),
        },
      },
      signal,
    }),
  );
}

function LiveDiagnosticsStream({
  source,
  filter,
  processName,
  follow,
  go,
}: {
  source: string;
  filter: DiagnosticsFilter;
  processName: EdgeProcess;
  follow: boolean;
  go: Go;
}) {
  const fetchPage = useCallback(
    (cursor: string | undefined, signal: AbortSignal) =>
      fetchDiagnosticsPage(source, filter, processName, cursor, signal),
    [source, filter, processName],
  );

  const list = usePagedList<DiagPage | EdgeDiagPage>({
    queryKey: qk.diagnostics(source, filter),
    fetchPage,
    rowKey: (row) => row.id,
    interval: follow ? 5_000 : undefined,
  });

  const rows = useMemo(() => list.data?.pages.flatMap((p) => p.items) ?? [], [list.data]);
  const gaps = useMemo(() => {
    const out: string[] = [];
    for (const p of list.data?.pages ?? []) {
      const text = gapText(p.gap);
      if (text && !out.includes(text)) out.push(text);
    }
    return out;
  }, [list.data]);

  return (
    <DiagnosticsLogTable
      source={source}
      rows={rows}
      gaps={gaps}
      error={list.error}
      isFetching={list.isFetching}
      hasNextPage={list.hasNextPage}
      onRetry={() => void list.refetch()}
      onLoadMore={() => void list.fetchNextPage()}
      go={go}
    />
  );
}

async function exportDiagnosticsLogs(source: string, filter: DiagnosticsFilter, processName: EdgeProcess) {
  if (source === "core") {
    await download(
      "/diagnostics/core/export",
      { from: filter.from, severity: filter.severity, q: filter.q },
      "picket-core-logs.txt",
    );
    return;
  }
  await download(
    `/diagnostics/edges/${encodeURIComponent(source)}/export`,
    { from: filter.from, process: processName, severity: filter.severity, q: filter.q },
    `picket-${source}-${processName}-logs.txt`,
  );
}

function asDiagWindow(value: string | undefined): DiagWindow {
  return WINDOWS.includes(value as DiagWindow) ? (value as DiagWindow) : "24h";
}

function asDiagSeverity(value: string | undefined): Severity | "all" {
  return SEVERITIES.includes(value as Severity) ? (value as Severity) : "all";
}

function asDiagProcess(value: string | undefined): EdgeProcess {
  return PROCESSES.includes(value as EdgeProcess) ? (value as EdgeProcess) : "edge";
}

export function LiveDiagnosticsPage({
  source = "core",
  search,
  filters,
  onRouteChange,
  go,
}: Readonly<{
  source?: string;
  search: string;
  filters?: LiveFilters;
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }) => void;
  go: Go;
}>) {
  const edgesQuery = useEdges();
  const edges = edgesQuery.data ?? [];
  const selectedEdge = source !== "core" ? edges.find((e) => e.id === source) : undefined;
  const offline = source !== "core" && selectedEdge !== undefined && !selectedEdge.status?.online;
  const awaitingEdgeState = source !== "core" && edgesQuery.isPending && selectedEdge === undefined;

  const windowKey = asDiagWindow(filters?.window);
  const severity = asDiagSeverity(filters?.severity);
  const processName = asDiagProcess(filters?.process);
  const [anchorMs, setAnchorMs] = useState(() => Date.now());
  const windowFrom = useMemo(
    () => new Date(anchorMs - WINDOW_SECONDS[windowKey] * 1000).toISOString(),
    [anchorMs, windowKey],
  );
  const [follow, setFollow] = useState(false);
  const [exportError, setExportError] = useState("");
  const [exporting, setExporting] = useState(false);

  function setFilterKey(key: "window" | "severity" | "process", value: string, defaultValue: string) {
    const next: LiveFilters = { ...filters };
    if (value === defaultValue) Reflect.deleteProperty(next, key);
    else next[key] = value;
    onRouteChange({ filters: Object.keys(next).length > 0 ? next : undefined });
  }

  const filter = useMemo<DiagnosticsFilter>(
    () => ({
      window: windowKey,
      from: windowFrom,
      severity: severity === "all" ? undefined : severity,
      q: search.trim() || undefined,
      ...(source !== "core" ? { process: processName } : {}),
    }),
    [windowKey, windowFrom, severity, search, source, processName],
  );

  async function handleExport() {
    setExportError("");
    setExporting(true);
    try {
      await exportDiagnosticsLogs(source, filter, processName);
    } catch (e) {
      setExportError(errorMessage(e));
    } finally {
      setExporting(false);
    }
  }

  return (
    <>
      <DiagnosticsToolbar
        source={source}
        edges={edges}
        offline={offline}
        processName={processName}
        windowKey={windowKey}
        severity={severity}
        follow={follow}
        term={search}
        exporting={exporting}
        onSourceChange={(next) => go("diagnostics", next)}
        onProcessChange={(next) => setFilterKey("process", next, "edge")}
        onWindowChange={(win) => {
          setAnchorMs(Date.now());
          setFilterKey("window", win, "24h");
        }}
        onSeverityChange={(next) => setFilterKey("severity", next, "all")}
        onFollowChange={setFollow}
        onTermChange={(next) => onRouteChange({ search: next })}
        onExport={() => void handleExport()}
      />

      {exportError && (
        <div className="log-gap" role="alert">
          <Note severity="warning" title="Could not export logs">
            <p>{exportError}</p>
          </Note>
        </div>
      )}

      {offline && (
        <div className="log-empty">
          Gateway logs are unavailable while disconnected.{" "}
          <a className="text-link" {...go.link("diagnostics", "core", source)}>
            Search Core logs
          </a>
        </div>
      )}

      {!offline && awaitingEdgeState && <p className="log-empty">Loading gateway status…</p>}

      {!offline && !awaitingEdgeState && (
        <LiveDiagnosticsStream
          source={source}
          filter={filter}
          processName={processName}
          follow={follow}
          go={go}
        />
      )}
    </>
  );
}
