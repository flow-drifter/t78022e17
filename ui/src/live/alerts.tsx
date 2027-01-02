import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { useQueries, useQuery } from "@tanstack/react-query";
import {
  Check,
  FileText,
  FolderGit2,
  Globe,
  Inbox,
  Layers,
  List,
  Monitor,
  Network,
  Puzzle,
  Radar,
  RotateCcw,
  Router,
  ScrollText,
  Search,
  Settings,
} from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { client, request, unwrap } from "@/api/http";
import {
  useAlertCounts,
  useAlertKinds,
  useAlertMutation,
  useAlerts,
  useResolvedAlerts,
  useOpenAlertsPreview,
  type AlertFilter,
} from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import { useFlushLookupProvider, useLookupProviderStatus } from "@/api/queries/lookups";
import { usePlugins } from "@/api/queries/plugins";
import { useControllerStatus, useKnownDevices, useUnifiNetworks } from "@/api/queries/unifi";
import type {
  Alert,
  AlertCounts,
  AlertDetail,
  AlertKindView,
  AllowGrant,
  Coverage,
  EdgeView,
  KnownDevice,
  LookupFlushed,
  LookupProviderDef,
  LookupProviderStatus,
} from "@/api/types";
import { parseActivationDetails } from "@/lib/activation-details";
import { displayText, flaggedDomainsOf, unfangDomain } from "@/lib/defang";
import { wholeFailures } from "@/lib/guard-failures";
import { pluginComponent } from "@/lib/log-components";
import { ALERT_AREA, ALERT_STATE, ALERT_TYPE, label, options, SELF_TEST_RESULT, SEVERITY } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { DeviceArt } from "@/shared/art";
import { firstNames } from "@/shared/more";
import {
  Action,
  ActionHint,
  AlertIcon,
  FactList,
  HeaderLink,
  Identity,
  LinkRow,
  Note,
  Panels,
  QuickActions,
  Section,
  State,
  UnavailableAction,
  alertColour,
  type AlertSeverity,
  type FactRow,
  type PanelItem,
} from "@/shared/primitives";
import {
  cleanLiveFilters,
  diagEdgeRouteId,
  fmt,
  type Go,
  type LinkProps,
  type LiveFilters,
  type SelectCopy,
  type SelectTab,
} from "@/shared/routes";
import { PluginInPlace } from "@/shared/plugins";
import { capitalise, useListPage } from "@/shared/table";
import { relativeTime, timestamp } from "@/shared/time";
import { IgnoreRecordedRule } from "./ignore-rule";
import { InspectorShell } from "./inspector-shell";
import { Loading, loadingPanels } from "./loading";
import { formatSafeLookupDetail, LiveAlertEvidence } from "./alert-evidence";
import {
  CrosscheckPausedSection,
  DnssecBogusDetailsBlock,
  DnssecUnavailableSection,
  LanCaListenerAlertSection,
  ProxyUnreachableSection,
  TrustStoreExpirySection,
  UpstreamDisagreesDetailsBlock,
} from "./alert-dns-trust";
import {
  AlertGatewayRow,
  alertLogRange,
  AlertLogsLink,
  BroadRuleSection,
  BundleBuildFailedSection,
  BundleGuardrailSection,
  EdgeKeyMismatchSection,
  FeedAddedSection,
  FeedHeldAlertActions,
  FeedHeldAlertSection,
  FeedRedirectAddedSection,
  FeedRulesDroppedSection,
  PicketRulesOffSection,
  formatZoneDisplay,
  objArray,
  OverblockPolicyActions,
  PossibleOverblockSection,
  ResolutionHint,
  SafetyCheckIncompleteSection,
  SafetyFindingSection,
  TrafficAlertPolicyActions,
  TrafficAlertRelatedPolicyLinks,
  TransitionFindingSection,
  UiAuthFailuresSection,
  UpstreamInvalidSpikeSection,
  VerifiedEntityRow,
} from "./alert-findings";
import { EntityName } from "./entity-name";
import {
  asRecord,
  asSeverity,
  deviceContextLine,
  lookupStateLabel,
  numField,
  strArrayField,
  strField,
  toQueryInstant,
} from "./helpers";
import { ListFilters } from "./filter-menu";
import { ListPage, ListRow } from "./list-page";
import { alertNetworkId, encodeNetworkKey } from "./network-model";
import { useLiveSession } from "./provider";
import { PageReadGap, PageReadNote, ReadErrorNote, useAlreadyShown } from "./read-note";
import { WaysOn } from "./ways-on";
import { resolveVerifiedDeviceTarget } from "./unifi-identity";
import { UnifiLeftBehindMemberships } from "./unifi-writes";
import { mapWriteError } from "./write-feedback";
import { ProfileName } from "./profile-label";

const FALLBACK_EVIDENCE_KINDS = new Set([
  "category_blocked",
  "category_answered",
  "dnssec_bogus",
  "upstream_disagrees",
  "wire_mismatch",
  "transition_false_block",
  "transition_false_allow",
]);

const SECURITY_TRAFFIC_KINDS = new Set([
  "category_blocked",
  "category_answered",
  "dnssec_bogus",
  "upstream_disagrees",
  "wire_mismatch",
]);

const LOOKUP_PROVIDER_KINDS = new Set([
  "lookup_provider_down",
  "lookup_provider_auth_failed",
  "lookup_self_test_failed",
  "edge_page_file_refetched",
]);

export function edgeName(edges: readonly EdgeView[] | undefined, edgeId: string | null | undefined): string {
  if (!edgeId) return "—";
  const found = edges?.find((e) => e.id === edgeId);
  return escapeControl(found?.name || edgeId);
}

function logsLinkArgs(edge: EdgeView | undefined, alert: Alert, fallbackEdgeId?: string): Parameters<Go> {
  const range = alertLogRange(alert);
  const edgeId = alert.edge ?? fallbackEdgeId ?? undefined;
  if (edgeId) {
    if (edge?.status?.online) return ["diagnostics", diagEdgeRouteId(edgeId), undefined, undefined, undefined, range];
    return ["diagnostics", "core", edgeId, undefined, undefined, range];
  }
  const crashing = recordedIdOf(alert, "plugin_crashing", "module");
  if (crashing) return ["diagnostics", "core", undefined, undefined, undefined, { ...range, component: pluginComponent(crashing) }];
  return ["diagnostics", "core", alert.feed_provider || alert.feed || alert.bundle || "", undefined, undefined, range];
}

function detailRecord(detail: unknown): Record<string, unknown> | undefined {
  return detail && typeof detail === "object" && !Array.isArray(detail)
    ? (detail as Record<string, unknown>)
    : undefined;
}

function isResolvedByHand(detail: unknown): boolean {
  return detailRecord(detail)?.by === "hand";
}

function isResolvedByEdgeDeleted(detail: unknown): boolean {
  return detailRecord(detail)?.edge_deleted === true;
}

function latestResolvedByEdgeDeleted(history: readonly AlertDetail["history"][number][]): boolean {
  for (let i = history.length - 1; i >= 0; i--) {
    const entry = history[i];
    if (entry?.change === "resolved") {
      return isResolvedByEdgeDeleted(entry.detail);
    }
  }
  return false;
}

function historyRecordId(detail: unknown): string | undefined {
  const r = detailRecord(detail)?.record;
  return typeof r === "string" && r.length > 0 ? r : undefined;
}

function formatSeverityName(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const clean = escapeControl(raw.trim());
  return clean.length > 0 ? capitalise(clean) : undefined;
}

function reclassifiedHistoryLabel(detail: unknown): string {
  const rec = detailRecord(detail);
  const from = formatSeverityName(rec?.from);
  const to = formatSeverityName(rec?.to);
  if (from && to) return `Severity changed from ${from} to ${to}`;
  if (to) return `Severity changed to ${to}`;
  if (from) return `Severity changed from ${from}`;
  return "Severity changed";
}

function historyObservedTime(detail: unknown): string | undefined {
  const raw = detailRecord(detail)?.time;
  return typeof raw === "string" && raw.trim().length > 0 ? raw.trim() : undefined;
}

const RESOLVED_FLAG_NOTES: ReadonlyArray<readonly [string, string]> = [
  ["edge_deleted", "Deleting the gateway cleared this alert automatically."],
  ["bundle_deleted", "Deleting the bundle cleared this alert automatically."],
  ["provider_deleted", "Deleting the lookup provider cleared this alert automatically."],
  ["self_test_removed", "Removing the self-test cleared this alert automatically."],
  ["rule_left_bundle", "The rule was removed from this bundle."],
  ["cancelled", "A $badfilter rule now cancels the rule."],
  ["gone", "The referenced target was removed."],
  ["unused", "The referenced item is no longer in use."],
  ["fits", "The compiled output now fits within limits."],
];

function resolvedHistoryNote(detail: unknown): string | undefined {
  const rec = detailRecord(detail);
  if (!rec || rec.by === "hand") return undefined;
  for (const [flag, message] of RESOLVED_FLAG_NOTES) {
    if (rec[flag] === true) return message;
  }
  if (typeof rec.discarded === "number") return `Pending run #${fmt(rec.discarded)} was discarded.`;
  if (rec.open_findings === 0) return "No open findings remain.";
  if (rec.suffixes === 0) return "No affected suffixes remain.";
  if (typeof rec.by === "string" && rec.by.trim().length > 0) {
    return rec.by === "complete_read"
      ? "Cleared after a complete UniFi inventory refresh."
      : `Cleared by ${escapeControl(rec.by.trim())}.`;
  }
  return undefined;
}

function historyEntryLabel(entry: AlertDetail["history"][number]): string {
  switch (entry.change) {
    case "resolved":
      return isResolvedByHand(entry.detail) ? "Resolved by hand" : "Cleared automatically";
    case "reopened_by_hand":
      return "Reopened by hand";
    case "reopened":
      return "Reopened";
    case "raised":
      return "Alert opened";
    case "repeated":
      return "Detected again";
    case "reclassified":
      return reclassifiedHistoryLabel(entry.detail);
    case "condition_appeared":
      return "Condition appeared on gateway";
    case "condition_cleared":
      return "Condition cleared on gateway";
    default:
      return escapeControl(entry.change);
  }
}

function historyEntryNote(entry: AlertDetail["history"][number]): string | undefined {
  if (entry.change === "resolved") return resolvedHistoryNote(entry.detail);
  if (entry.change === "condition_cleared") {
    return "Gateway reported the condition cleared; alert resolution follows snapshots.";
  }
  if (entry.change === "reclassified") {
    const rec = detailRecord(entry.detail);
    if (!formatSeverityName(rec?.from) && !formatSeverityName(rec?.to)) {
      return "Prior and new severity were not recorded.";
    }
  }
  return undefined;
}

function activationResourceLabel(
  bundleId: string | undefined,
  lookupId: string | undefined,
  configId: string | undefined,
): ReactNode {
  if (bundleId) return <>Bundle · <EntityName kind="bundles" id={bundleId} noun="bundle" /></>;
  if (lookupId) return <>Lookup provider · <EntityName kind="lookup-providers" id={lookupId} noun="lookup provider" /></>;
  if (configId) return `Configuration · ${escapeControl(configId.slice(0, 16))}`;
  return undefined;
}

function activationSummaryText(open: boolean, resolvedByHand: boolean, clearedByEdgeDeleted: boolean): string {
  if (open) {
    return "Check the gateway diagnostics for the failed activation. This alert resolves automatically once the gateway runs this version or its replacement, or no longer needs it.";
  }
  if (resolvedByHand) return "Resolved manually.";
  if (clearedByEdgeDeleted) return "Deleting the gateway cleared this alert automatically.";
  return "The gateway ran this version or its replacement, or no longer needed it. Core resolved this alert automatically.";
}

function alertStateLabel(open: boolean, resolvedByHand: boolean, short = false): string {
  if (open) return "Open";
  if (resolvedByHand) return "Resolved";
  return short ? "Cleared" : "Cleared automatically";
}

type ReplayCoverageState =
  | { status: "pending" }
  | { status: "error"; error: unknown; retry: () => void }
  | { status: "ready"; data: Coverage };

interface ReplayWindow {
  status: "retained" | "partial" | "expired" | "pending" | "unavailable";
  from?: string;
  to?: string;
  retainedFrom?: string;
}

function replayPaddingMs(pointCount: number, rawSpan: number, retentionMs: number | null): number {
  if (pointCount === 0) return 0;
  if (retentionMs === null) return 60_000;
  return Math.max(0, Math.min(60_000, Math.floor((retentionMs - rawSpan) / 2)));
}

function parseTimestampList(values: (string | undefined)[]): number[] {
  return values
    .filter((s): s is string => Boolean(s))
    .map((s) => Date.parse(s))
    .filter((ms) => !Number.isNaN(ms));
}

/**
 * An alert for answers found later counts matches from anywhere in the log before it, and its details hold the time
 * of one of them.
 */
const hasUnstatedMatches = (alert: Alert) => alert.kind === "category_answered" && alert.count > 1;

function parseReplayTimestamps(alert: Alert, details: Record<string, unknown>, wholeLog: boolean): number[] {
  if (wholeLog && hasUnstatedMatches(alert)) return [0, ...parseTimestampList([alert.last_seen])];
  const answeredMs = parseTimestampList([strField(details, "answered_at")])[0];
  if (answeredMs === undefined) return parseTimestampList([alert.first_seen, alert.last_seen, strField(details, "at")]);
  // An answer found days later must not be joined with the time it was found. A live alert that repeats keeps its
  // earlier first_seen.
  const firstSeenMs = Date.parse(alert.first_seen);
  return !hasUnstatedMatches(alert) && firstSeenMs <= answeredMs ? [firstSeenMs, answeredMs] : [answeredMs];
}

function resolveReplayFloor(
  coverage: Coverage | undefined,
  nowMs: number,
  retentionMs: number | null,
): { floorMs: number | null; retainedFrom: string | undefined } {
  const retainedStr = coverage?.query_logs.retained_from;
  const retainedMs = retainedStr ? Date.parse(retainedStr) : Number.NaN;
  if (!Number.isNaN(retainedMs) && retainedStr) {
    return { floorMs: retainedMs, retainedFrom: retainedStr };
  }
  if (retentionMs !== null) {
    const floorMs = nowMs - retentionMs;
    return { floorMs, retainedFrom: toQueryInstant(floorMs) };
  }
  return { floorMs: null, retainedFrom: undefined };
}

function clampReplayWindow(
  rawStartMs: number,
  rawEndMs: number,
  padMs: number,
  retentionMs: number | null,
  floorMs: number | null,
  retainedFrom: string | undefined,
): ReplayWindow {
  // Decide expiry against the actual unpadded interval so padding cannot resurrect expired answers.
  if (floorMs !== null && rawEndMs < floorMs) {
    return { status: "expired", retainedFrom };
  }
  // Core reads `[from, to)` against microsecond times, and Date.parse drops the sub-millisecond
  // part: end at least one millisecond past the last occurrence's millisecond so it is replayed.
  const endMs = Math.max(rawEndMs + padMs, rawEndMs + 1);
  let startMs = rawStartMs - padMs;
  // The Queries console reports a window longer than retention as partial coverage.
  if (retentionMs !== null) startMs = Math.max(startMs, endMs - retentionMs);
  if (floorMs !== null) startMs = Math.max(startMs, floorMs);
  return {
    // A start past the first occurrence's millisecond may omit it, whether the retained floor or the
    // length limit moved it.
    status: startMs > rawStartMs ? "partial" : "retained",
    from: toQueryInstant(startMs),
    to: toQueryInstant(endMs),
    retainedFrom,
  };
}

function buildReplayWindow(
  alert: Alert,
  details: Record<string, unknown>,
  coverageState: ReplayCoverageState,
  wholeLog: boolean,
): ReplayWindow {
  if (coverageState.status === "pending") return { status: "pending" };
  if (coverageState.status === "error") return { status: "unavailable" };
  const coverage = coverageState.data;
  const nowMs = Date.now();
  const points = parseReplayTimestamps(alert, details, wholeLog);
  const rawStartMs = points.length > 0 ? Math.min(...points) : nowMs - 3_600_000;
  const rawEndMs = points.length > 0 ? Math.max(...points) : nowMs;
  const retentionS = coverage.query_logs.retention_s;
  const retentionMs = typeof retentionS === "number" && retentionS > 0 ? retentionS * 1000 : null;
  const padMs = replayPaddingMs(points.length, rawEndMs - rawStartMs, retentionMs);
  const { floorMs, retainedFrom } = resolveReplayFloor(coverage, nowMs, retentionMs);
  return clampReplayWindow(rawStartMs, rawEndMs, padMs, retentionMs, floorMs, retainedFrom);
}

function replayMetaLabel(status: ReplayWindow["status"]): string {
  if (status === "partial") return "Retained part of alert interval";
  if (status === "expired") return "Recent retained queries";
  if (status === "pending") return "Checking query log retention…";
  if (status === "unavailable") return "Retention unavailable · scoped query search";
  return "Exact interval replay";
}

/** What the links by name, by domain and by device say about the time they cover. */
function replayMetaLabels(
  alert: Alert,
  details: Record<string, unknown>,
  status: ReplayWindow["status"],
  clientStatus: ReplayWindow["status"],
): { name: string; domain: string; client: string } {
  const labels = { name: replayMetaLabel(status), domain: replayMetaLabel(status), client: replayMetaLabel(clientStatus) };
  if (!hasUnstatedMatches(alert)) return labels;
  const inLog = (s: ReplayWindow["status"]) => s === "retained" || s === "partial";
  if (inLog(status)) {
    // These alerts are grouped by domain, and `name` is that of one match.
    labels.name = "Retained queries for this name; other matches may be for other names";
    labels.domain = "Retained queries under this domain up to the last alert";
  }
  if (inLog(clientStatus) && strField(details, "answered_at") !== undefined) {
    labels.client = "Time around one match; other matches may be outside it";
  }
  return labels;
}

function stripTrailingDots(name: string | undefined): string | undefined {
  if (!name) return undefined;
  let end = name.length;
  while (end > 0 && name[end - 1] === ".") end--;
  return end > 0 ? name.slice(0, end) : undefined;
}

function buildActivationFacts(
  stage: string | undefined,
  part: string | undefined,
  resourceLabel: ReactNode,
  version: string | undefined,
  edgeId: string | undefined,
  edges: EdgeView[] | undefined,
): FactRow[] {
  const rows: FactRow[] = [];
  if (stage) rows.push({ label: "Stage", value: escapeControl(stage) });
  if (part) rows.push({ label: "Part", value: escapeControl(part) });
  if (resourceLabel) rows.push({ label: "Resource", value: resourceLabel });
  if (version) rows.push({ label: "Version", value: escapeControl(version.slice(0, 16)) });
  if (edgeId) rows.push({ label: "Gateway", value: edgeName(edges, edgeId) });
  return rows;
}

function keyedHistoryItems(entries: readonly AlertDetail["history"][number][]) {
  const counts = new Map<string, number>();
  return entries.map((entry) => {
    const base = `${entry.at}-${entry.change}`;
    const seen = counts.get(base) ?? 0;
    counts.set(base, seen + 1);
    return { entry, key: seen === 0 ? base : `${base}#${seen}` };
  });
}

function HistoryRecordLinks({
  recordId,
  check,
  keepsEvidence,
  selectCopy,
  go,
}: Readonly<{
  recordId: string;
  check: { isSuccess?: boolean; error?: unknown; refetch: () => Promise<unknown> } | undefined;
  keepsEvidence: boolean;
  selectCopy: SelectCopy;
  go: Go;
}>) {
  const logExpired = check?.error instanceof ApiError && check.error.status === 404;
  const logError = check?.error && !logExpired ? check.error : null;
  return (
    <span>
      {" "}
      ·{" "}
      {check?.isSuccess && (
        <a className="text-link" {...go.link("queries", recordId)}>
          View query
        </a>
      )}
      {logExpired && <small>Query expired from log</small>}
      {logError && (
        <>
          <small>Query check failed</small>{" "}
          <button type="button" className="text-link" onClick={() => void check?.refetch()}>
            Retry
          </button>
        </>
      )}
      {!check?.isSuccess && !logExpired && !logError && <small>Checking query log…</small>}
      {keepsEvidence && (
        <>
          {" "}
          ·{" "}
          <a className="text-link" {...selectCopy.link(recordId)}>
            View evidence copy
          </a>
        </>
      )}
    </span>
  );
}

function HistoryConditionObserved({ observedAt }: Readonly<{ observedAt: string | undefined }>) {
  if (!observedAt) return <>Observed time not recorded</>;
  const valid = Number.isFinite(new Date(observedAt).getTime());
  return <>Observed {valid ? timestamp(observedAt) : escapeControl(observedAt)}</>;
}

function HistoryRow({
  entry,
  check,
  keepsEvidence,
  selectCopy,
  go,
}: Readonly<{
  entry: AlertDetail["history"][number];
  check: { isSuccess?: boolean; error?: unknown; refetch: () => Promise<unknown> } | undefined;
  keepsEvidence: boolean;
  selectCopy: SelectCopy;
  go: Go;
}>) {
  const recordId = historyRecordId(entry.detail);
  const isCondition = entry.change === "condition_appeared" || entry.change === "condition_cleared";
  const observedAt = isCondition ? historyObservedTime(entry.detail) : undefined;
  const note = historyEntryNote(entry);

  return (
    <li className="row">
      <div>
        <span>{historyEntryLabel(entry)}</span>
        {recordId && (
          <HistoryRecordLinks
            recordId={recordId}
            check={check}
            keepsEvidence={keepsEvidence}
            selectCopy={selectCopy}
            go={go}
          />
        )}
        {(isCondition || note) && (
          <div>
            <small>
              {isCondition && <HistoryConditionObserved observedAt={observedAt} />}
              {isCondition && note ? " · " : null}
              {note}
            </small>
          </div>
        )}
      </div>
      {isCondition ? <span>Ingested {relativeTime(entry.at)}</span> : relativeTime(entry.at)}
    </li>
  );
}

function AlertHistoryPanel({
  detail,
  edges,
  keepsEvidence,
  selectCopy,
  go,
}: Readonly<{
  detail: AlertDetail;
  edges: EdgeView[] | undefined;
  keepsEvidence: boolean;
  selectCopy: SelectCopy;
  go: Go;
}>) {
  const { alert, history, history_dropped } = detail;
  const edge = edges?.find((e) => e.id === alert.edge);
  const reversed = useMemo(() => keyedHistoryItems([...history].reverse()), [history]);
  const { items, pager } = useListPage(reversed, "events", 8);

  const visibleRecordIds = useMemo(() => {
    const ids = new Set<string>();
    for (const { entry } of items) {
      const id = historyRecordId(entry.detail);
      if (id) ids.add(id);
    }
    return [...ids];
  }, [items]);

  const logChecks = useQueries({
    queries: visibleRecordIds.map((recordId) => ({
      queryKey: qk.logRecord(recordId),
      queryFn: ({ signal }: { signal: AbortSignal }) =>
        unwrap(client.GET("/api/ui/v1/logs/{id}", { params: { path: { id: recordId } }, signal })),
      retry: false,
    })),
  });

  const logStateById = new Map(visibleRecordIds.map((id, idx) => [id, logChecks[idx]]));

  return (
    <Section
      title="History"
      action={
        <HeaderLink link={go.link(...logsLinkArgs(edge, alert))} label="View logs" />
      }
    >
      <FactList
        rows={[
          { label: "First seen", value: timestamp(alert.first_seen) },
          { label: "Last seen", value: relativeTime(alert.last_seen) },
          ...(alert.resolved_at ? [{ label: "Resolved at", value: timestamp(alert.resolved_at) }] : []),
          { label: "Occurrences", value: fmt(alert.count) },
          { label: "Area", value: label(ALERT_AREA, alert.area) },
          { label: "Type", value: label(ALERT_TYPE, alert.type) },
        ]}
      />
      {history_dropped > 0 && (
        <p>{fmt(history_dropped)} older history entries were omitted between the first and newest events.</p>
      )}
      <div className="check-history">
        <ol>
          {items.map(({ entry, key }) => {
            const recordId = historyRecordId(entry.detail);
            return (
              <HistoryRow
                key={key}
                entry={entry}
                check={recordId ? logStateById.get(recordId) : undefined}
                keepsEvidence={keepsEvidence}
                selectCopy={selectCopy}
                go={go}
              />
            );
          })}
        </ol>
        {pager}
      </div>
    </Section>
  );
}

function ActivationFailureSection({
  alert,
  history,
  edges,
  go,
}: Readonly<{
  alert: Alert;
  history: readonly AlertDetail["history"][number][];
  edges: EdgeView[] | undefined;
  go: Go;
}>) {
  const d = parseActivationDetails(alert.details);
  const edgeId = alert.edge ?? d.edge;
  const edge = edges?.find((e) => e.id === edgeId);
  const open = alert.state === "open";
  const target = d.target;
  const bundleId = alert.bundle ?? target?.bundle;
  const lookupId = target?.verdict_set;
  const configId = target?.config;
  const version = target?.head ?? target?.assignment ?? configId;
  const resourceLabel = target?.assignment
    ? "UniFi assignment"
    : activationResourceLabel(bundleId, lookupId, configId);
  const facts = buildActivationFacts(d.stage, d.part, resourceLabel, version, edgeId, edges);
  if (open && d.dns_ends) facts.push({ label: "DNS on UniFi networks stops", value: timestamp(d.dns_ends) });
  const edgeOnline = Boolean(edge?.status?.online && edgeId);
  const clearedByEdgeDeleted = !open && !alert.resolved_by_hand && latestResolvedByEdgeDeleted(history);

  return (
    <>
      <Section
        title="Activation failure"
        action={
          <HeaderLink link={go.link(...logsLinkArgs(edge, alert, edgeId))} label="View logs" />
        }
      >
        {d.reason && <p>{escapeControl(d.reason)}</p>}
        <FactList rows={facts} />
        <p>{activationSummaryText(open, alert.resolved_by_hand, clearedByEdgeDeleted)}</p>
      </Section>
      <Section title="Affected resources">
        {edgeId && <AlertGatewayRow edgeId={edgeId} edges={edges} go={go} />}
        {bundleId && (
          <VerifiedEntityRow kind="bundles" id={bundleId} page="bundles" meta="Bundle" icon={<Layers size={16} />} go={go} />
        )}
        {lookupId && (
          <VerifiedEntityRow kind="lookup-providers" id={lookupId} page="lookups" meta="Lookup provider" icon={<Radar size={16} />} go={go} />
        )}
        <LinkRow
          go={go}
          page="diagnostics"
          id={edgeOnline && edgeId ? diagEdgeRouteId(edgeId) : "core"}
          search={edgeOnline ? "" : (edgeId ?? "")}
          filters={alertLogRange(alert)}
          label={edgeOnline ? `Gateway logs · ${edgeName(edges, edgeId)}` : "Search Core logs"}
          meta="Diagnostics"
          icon={<ScrollText size={16} />}
        />
      </Section>
    </>
  );
}

interface StructuredAlertDetails {
  rule?: string;
  family?: string;
  network?: string;
  reason?: string;
  last_error?: string;
  files?: string[];
  count?: number;
  name?: string;
  target?: string;
  device?: string;
  observed?: number;
  window_s?: number;
  detected_at?: string;
  verified_at?: string;
  unprotected_from?: string;
  protected_at?: string;
  uninterrupted_protection?: boolean;
  provider?: string;
  providers?: { id: string; name: string }[];
  steps?: string | string[];
}

function asAlertDetails(details: unknown): StructuredAlertDetails {
  if (!details || typeof details !== "object" || Array.isArray(details)) return {};
  return details;
}

function lookupProviderIdOf(alert: Alert, details: StructuredAlertDetails): string | undefined {
  if (!LOOKUP_PROVIDER_KINDS.has(alert.kind)) return undefined;
  return typeof details.provider === "string" && details.provider.length > 0 ? details.provider : undefined;
}

/** The resource that only the details of the alert's kind record, under `field`. */
function recordedIdOf(alert: Alert, kind: string, field: string): string | undefined {
  const id = asRecord(alert.details)[field];
  return alert.kind === kind && typeof id === "string" && id ? id : undefined;
}

function alertStepsList(steps: string | string[] | undefined): string[] {
  if (Array.isArray(steps)) return steps.filter((s) => s.trim().length > 0);
  if (typeof steps === "string" && steps.trim().length > 0) return [steps];
  return [];
}

function AlertStepsSection({ steps }: Readonly<{ steps?: string | string[] }>) {
  const list = alertStepsList(steps);
  if (list.length === 0) return null;
  const counts = new Map<string, number>();
  const keyed = list.map((step) => {
    const seen = counts.get(step) ?? 0;
    counts.set(step, seen + 1);
    return { key: seen === 0 ? step : `${step}#${seen}`, step };
  });
  return (
    <Section title="Recorded steps">
      <ol>
        {keyed.map(({ key, step }) => (
          <li key={key}>{escapeControl(step)}</li>
        ))}
      </ol>
    </Section>
  );
}

function formatFamilyLabel(family: string | undefined): string | undefined {
  if (family === "ipv6") return "IPv6";
  if (family === "ipv4") return "IPv4";
  return family ? escapeControl(family) : undefined;
}

function resolveNetworkLabel(
  networks: readonly { edge: string; id?: string | null; name?: string | null }[] | undefined,
  edgeId: string,
  networkId: string,
): string {
  const matched = networks?.find((n) => n.edge === edgeId && n.id === networkId);
  const rawName = matched?.name;
  return escapeControl(rawName && rawName.trim().length > 0 ? rawName : networkId);
}

function ResolvedNetworkName({ edgeId, networkId }: Readonly<{ edgeId: string; networkId: string }>) {
  const networksQuery = useUnifiNetworks();
  return <>{resolveNetworkLabel(networksQuery.data, edgeId, networkId)}</>;
}

function AlertNetworkName({
  edgeId,
  networkId,
}: Readonly<{
  edgeId: string | null | undefined;
  networkId: string;
}>) {
  if (!edgeId) return <>{escapeControl(networkId)}</>;
  return <ResolvedNetworkName edgeId={edgeId} networkId={networkId} />;
}

function AlertNetworkLinkRow({
  edgeId,
  networkId,
  go,
}: Readonly<{
  edgeId: string;
  networkId: string;
  go: Go;
}>) {
  const networksQuery = useUnifiNetworks();
  const label = resolveNetworkLabel(networksQuery.data, edgeId, networkId);
  const network = networksQuery.data?.find((n) => n.edge === edgeId && n.id === networkId);
  return (
    <LinkRow
      go={go}
      page="networks"
      id={encodeNetworkKey(edgeId, networkId)}
      label={label}
      meta="Network"
      disabled={network?.enabled === false}
      icon={<Network size={16} />}
    />
  );
}

function DnsRedirectAlertSection({ alert }: Readonly<{ alert: Alert }>) {
  const d = asAlertDetails(alert.details);
  const open = alert.state === "open";
  const familyLabel = d.family === "ipv6" ? "IPv6" : "IPv4";
  const networkId = alertNetworkId(alert.details);
  const from = d.unprotected_from ?? d.detected_at;
  const until = d.protected_at ?? d.verified_at;
  const deltaMs = from && until ? Date.parse(until) - Date.parse(from) : Number.NaN;
  const durationS = Number.isFinite(deltaMs) && deltaMs >= 0 ? Math.round(deltaMs / 1000) : null;
  const exposure =
    alert.kind === "dns_redirect_exposure" ||
    alert.type === "security" ||
    d.uninterrupted_protection === false ||
    Boolean(d.unprotected_from);
  const rows: FactRow[] = [
    { label: "Family", value: familyLabel },
    ...(networkId
      ? [{ label: "Network", value: <AlertNetworkName edgeId={alert.edge} networkId={networkId} /> }]
      : []),
    ...(from ? [{ label: exposure ? "Protection lost" : "Detection time", value: timestamp(from) }] : []),
    ...(until ? [{ label: exposure ? "Protection restored" : "Verification time", value: timestamp(until) }] : []),
  ];
  return (
    <>
      <Section title="Action taken">
        {d.rule && <code className="rule">{escapeControl(d.rule)}</code>}
        {exposure ? (
          <>
            <p>
              {durationS === null
                ? `Picket restored the ${familyLabel} DNS redirect without verified uninterrupted gateway firewall protection.`
                : `Picket restored the ${familyLabel} DNS redirect after ${fmt(durationS)} seconds without verified uninterrupted gateway firewall protection.`}
            </p>
            <p>DNS requests could have reached the gateway unfiltered during this interval.</p>
            <FactList rows={rows} />
            {open && <p>Review UniFi traffic logs for this interval before resolving this alert.</p>}
          </>
        ) : (
          <>
            <p>
              Picket recreated the missing UniFi rule and verified the redirect. The gateway firewall blocked direct DNS
              requests throughout the repair.
            </p>
            <FactList rows={rows} />
          </>
        )}
      </Section>
      <AlertStepsSection steps={d.steps} />
    </>
  );
}

function NetworkCleanupFailedSection({ alert }: Readonly<{ alert: Alert }>) {
  const d = asAlertDetails(alert.details);
  const open = alert.state === "open";
  const networkId = alertNetworkId(alert.details);
  const familyLabel = formatFamilyLabel(d.family);
  const rows: FactRow[] = [
    ...(networkId
      ? [{ label: "Network", value: <AlertNetworkName edgeId={alert.edge} networkId={networkId} /> }]
      : []),
    ...(familyLabel ? [{ label: "Family", value: familyLabel }] : []),
  ];
  return (
    <>
      <Section title="Network cleanup">
        {d.reason && <p>{escapeControl(d.reason)}</p>}
        {rows.length > 0 && <FactList rows={rows} />}
        {open && <p>Verify the gateway’s UniFi write permissions. Picket will retry cleanup automatically.</p>}
      </Section>
      <AlertStepsSection steps={d.steps} />
    </>
  );
}

function VerifiedQueryLink({
  recordId,
  label,
  meta,
  checkingText,
  expiredTitle,
  expiredNote,
  errorTitle,
  keepsEvidence,
  selectCopy,
  go,
}: Readonly<{
  recordId: string | undefined;
  label: string;
  meta: string;
  checkingText: string;
  expiredTitle: string;
  expiredNote: string;
  errorTitle: string;
  keepsEvidence?: boolean;
  selectCopy?: SelectCopy;
  go: Go;
}>) {
  const liveRecordQuery = useQuery({
    queryKey: qk.logRecord(recordId ?? ""),
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/logs/{id}", { params: { path: { id: recordId ?? "" } }, signal })),
    enabled: Boolean(recordId),
    retry: false,
  });
  const recordShown = useAlreadyShown(liveRecordQuery.error);
  if (!recordId) return null;
  if (liveRecordQuery.data && (recordShown || !liveRecordQuery.error)) {
    return <LinkRow go={go} page="queries" id={recordId} label={label} meta={meta} icon={<Globe size={16} />} />;
  }
  const recordExpired = liveRecordQuery.error instanceof ApiError && liveRecordQuery.error.status === 404;
  const recordError = liveRecordQuery.error && !recordExpired ? liveRecordQuery.error : null;
  const preservedLink =
    keepsEvidence && selectCopy ? (
      <>
        {" "}
        <a className="text-link" {...selectCopy.link(recordId)}>
          Open preserved copy in Recorded evidence
        </a>
      </>
    ) : null;
  if (liveRecordQuery.isPending) return <Loading layout="text">{checkingText}</Loading>;
  if (recordExpired) {
    return (
      <Note title={expiredTitle}>
        <p>
          {expiredNote}
          {preservedLink}
        </p>
      </Note>
    );
  }
  if (recordError && !recordShown) {
    return (
      <Note
        severity="warning"
        title={errorTitle}
        action={
          <button type="button" className="text-link" onClick={() => void liveRecordQuery.refetch()}>
            Retry
          </button>
        }
      >
        <p>
          {errorMessage(recordError)}
          {preservedLink}
        </p>
      </Note>
    );
  }
  return null;
}

function matchRefusedGrant(
  items: readonly AllowGrant[] | undefined,
  edgeId: string | undefined,
  grantId: string | undefined,
  deviceMac: string | undefined,
  sourceAddr: string | undefined,
): AllowGrant | undefined {
  if (!items || !edgeId || !grantId) return undefined;
  return items.find((g) => {
    if (g.edge !== edgeId || g.id !== grantId) return false;
    if (deviceMac) return g.device === deviceMac;
    return !g.device && (!sourceAddr || g.source_addr === sourceAddr);
  });
}

function buildRefusedAllowFacts(params: {
  edgeId: string | undefined;
  edges: EdgeView[] | undefined;
  grantId: string | undefined;
  refusal: string | undefined;
  targetName: string | undefined;
  deviceMac: string | undefined;
  verifiedDeviceId: string | null;
  sourceAddr: string | undefined;
  reportedAt: string | undefined;
  matchedGrant: AllowGrant | undefined;
  flagged: ReadonlySet<string>;
}): FactRow[] {
  const rows: FactRow[] = [];
  if (params.edgeId) rows.push({ label: "Gateway", value: edgeName(params.edges, params.edgeId) });
  if (params.grantId) rows.push({ label: "Request ID", value: escapeControl(params.grantId) });
  if (params.refusal) rows.push({ label: "Refusal code", value: escapeControl(params.refusal) });
  if (params.targetName) rows.push({ label: "Requested domain", value: displayText(params.targetName, params.flagged) });
  if (params.deviceMac) rows.push({ label: "Device MAC", value: escapeControl(params.deviceMac) });
  if (params.verifiedDeviceId) rows.push({ label: "Controller device ID", value: escapeControl(params.verifiedDeviceId) });
  if (params.sourceAddr) rows.push({ label: "Source address", value: escapeControl(params.sourceAddr) });
  if (params.reportedAt) rows.push({ label: "Reported", value: timestamp(params.reportedAt) });
  if (params.matchedGrant) rows.push({ label: "Grant status", value: escapeControl(params.matchedGrant.state) });
  return rows;
}

function RefusedAllowSection({
  detail,
  edges,
  knownDevices,
  flagged,
  go,
}: Readonly<{
  detail: AlertDetail;
  edges: EdgeView[] | undefined;
  knownDevices: readonly KnownDevice[] | undefined;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const { alert } = detail;
  const d = asRecord(alert.details);
  const edgeId = alert.edge ?? strField(d, "edge");
  const edge = edges?.find((e) => e.id === edgeId);
  const grantId = strField(d, "grant") ?? strField(d, "grant_id");
  const recordId = strField(d, "record");
  const deviceMac = strField(d, "device");
  const sourceAddr = strField(d, "source_addr");
  const targetName = stripTrailingDots(strField(d, "name") ?? strField(d, "target"));
  const refusal = strField(d, "code") ?? strField(d, "refusal");
  const reason = strField(d, "reason");
  const alertReportedAt = strField(d, "reported_at");

  // Filter by edge, state=refused, and record so older refused grants are always found past the first 100.
  const grantsQuery = useQuery({
    queryKey: qk.allowGrants({ edge: edgeId ?? "", state: "refused", record: recordId ?? "", grant: grantId ?? "" }),
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/allow-grants", {
          params: {
            query: {
              edge: edgeId,
              state: "refused",
              ...(recordId ? { record: recordId } : {}),
              limit: 100,
            },
          },
          signal,
        }),
      ),
    enabled: Boolean(edgeId && grantId),
    retry: false,
  });

  // Correlate strictly by (gateway, device, request) with no cross-gateway fallback.
  const matchedGrant = matchRefusedGrant(grantsQuery.data?.items, edgeId, grantId, deviceMac, sourceAddr);
  const verifiedDeviceId = detail.device_id ?? matchedGrant?.device_id ?? null;
  const verifiedRecordId = matchedGrant?.record ?? recordId;
  const verifiedDevice = resolveVerifiedDeviceTarget({
    edgeId,
    deviceId: verifiedDeviceId,
    mac: deviceMac,
    knownDevices,
    edges,
  });

  const reportedAt = alertReportedAt ?? matchedGrant?.reported_at ?? undefined;
  const recordMeta = matchedGrant ? "Verified grant query record" : "Verified query record";
  const rows = buildRefusedAllowFacts({
    edgeId,
    edges,
    grantId,
    refusal,
    targetName,
    deviceMac,
    verifiedDeviceId,
    sourceAddr,
    reportedAt,
    matchedGrant,
    flagged,
  });

  return (
    <>
      <Section
        title="Refused temporary allow"
        action={
          <HeaderLink link={go.link(...logsLinkArgs(edge, alert, edgeId))} label="View logs" />
        }
      >
        {reason && <p>{escapeControl(reason)}</p>}
        <FactList rows={rows} />
        {grantsQuery.isError && (
          <ReadErrorNote
            title="Could not load refused allow grants"
            error={grantsQuery.error}
            onRetry={() => void grantsQuery.refetch()}
          />
        )}
      </Section>
      <Section title="Verified links">
        {edgeId && <AlertGatewayRow edgeId={edgeId} edges={edges} go={go} />}
        {verifiedDevice && (
          <LinkRow
            go={go}
            page={verifiedDevice.page}
            id={verifiedDevice.id}
            label={escapeControl(verifiedDevice.label)}
            meta={verifiedDevice.meta}
            icon={verifiedDevice.page === "clients" ? <Monitor size={16} /> : <Router size={16} />}
          />
        )}
        <VerifiedQueryLink
          recordId={verifiedRecordId}
          label={
            targetName
              ? `Blocked query · ${displayText(targetName, flagged)}`
              : `Query ${escapeControl(verifiedRecordId ?? "")}`
          }
          meta={recordMeta}
          checkingText={`Checking whether blocked query ${escapeControl(verifiedRecordId ?? "")} is still retained…`}
          expiredTitle="Blocked query expired from query log"
          expiredNote={`Query ${escapeControl(verifiedRecordId ?? "")} has aged out of the query log. A matching refused grant does not keep the original log row past retention.`}
          errorTitle="Could not verify blocked query record"
          go={go}
        />
      </Section>
    </>
  );
}

function useVerifiedLookupProvider(providerId: string | undefined) {
  const providersQuery = useEntities("lookup-providers", { enabled: Boolean(providerId) });
  const knownProvider = providerId ? providersQuery.data?.find((p) => p.id === providerId) : undefined;
  return { providersQuery, knownProvider };
}

function VerifiedLookupProviderSection({
  providerId,
  recordedName,
  knownProvider,
  providersPending,
  providersError,
  onRetryProviders,
  go,
}: Readonly<{
  providerId: string | undefined;
  recordedName?: string;
  knownProvider: LookupProviderDef | undefined;
  providersPending: boolean;
  providersError: unknown;
  onRetryProviders: () => void;
  go: Go;
}>) {
  if (!providerId) return null;
  if (knownProvider) {
    return (
      <Section title="Related">
        <LinkRow
          go={go}
          page="lookups"
          id={providerId}
          label={escapeControl(knownProvider.name || providerId)}
          meta="Lookup provider"
          icon={<Radar size={16} />}
        />
      </Section>
    );
  }
  if (providersError) {
    return (
      <Section title="Related">
        <ReadErrorNote
          title="Could not verify lookup provider"
          error={providersError}
          inCard
          onRetry={onRetryProviders}
        />
      </Section>
    );
  }
  if (providersPending) {
    return (
      <Section title="Related">
        <Loading layout="text">Checking whether lookup provider {escapeControl(recordedName || providerId)} still exists…</Loading>
      </Section>
    );
  }
  return (
    <Section title="Related">
      <Note title="Lookup provider deleted">
        <p>
          Lookup provider <strong>{escapeControl(recordedName || providerId)}</strong> (<code>{escapeControl(providerId)}</code>)
          is no longer configured in Core.
        </p>
      </Note>
    </Section>
  );
}

function LiveLookupSenderStatusSection({
  status,
  statusError,
  onRetry,
  edges,
  showAuthErrors,
}: Readonly<{
  status: LookupProviderStatus | undefined;
  statusError: unknown;
  onRetry: () => void;
  edges: EdgeView[] | undefined;
  showAuthErrors?: boolean;
}>) {
  const alreadyShown = useAlreadyShown(statusError);
  if (statusError && !(alreadyShown && status)) {
    return (
      <ReadErrorNote title="Could not load current live sender status" error={statusError} onRetry={onRetry} />
    );
  }
  if (!status || status.instances.length === 0) return null;
  return (
    <Section title="Current live sender status">
      {status.instances.map((inst) => {
        const whereLabel = inst.where === "core" ? "Picket Core" : edgeName(edges, inst.where);
        const parts = [
          inst.online ? "Online" : "Offline",
          inst.breaker_open ? "Breaker open" : "Breaker closed",
          lookupStateLabel(inst.state),
        ];
        if (showAuthErrors && inst.auth_errors > 0) {
          parts.push(`${fmt(inst.auth_errors)} auth ${inst.auth_errors === 1 ? "error" : "errors"}`);
        }
        return (
          <p key={inst.where}>
            <strong>{whereLabel}</strong> · {parts.join(" · ")}
            {inst.retry_at && <> · Retry after {timestamp(inst.retry_at)}</>}
          </p>
        );
      })}
    </Section>
  );
}

function buildLookupOutageRows(
  d: Record<string, unknown>,
  providerId: string | undefined,
  knownProvider: LookupProviderDef | undefined,
  edges: EdgeView[] | undefined,
): FactRow[] {
  const retryAt = strField(d, "retry_at");
  const pausedUntil = strField(d, "paused_until");
  const breakerEdges = strArrayField(d, "breaker_open_on_edges");
  const pausedEdges = strArrayField(d, "paused_on_edges");
  const refusedEdges = strArrayField(d, "refused_on_edges");
  const corePaused = d.paused_on_core === true;
  const coreBreaker = d.breaker_open_on_core === true;
  const coreRefused = d.refused_on_core === true;

  const rows: FactRow[] = [];
  if (providerId) {
    rows.push({ label: "Lookup provider", value: escapeControl(knownProvider?.name || providerId) });
  }
  rows.push(
    { label: "Core breaker", value: coreBreaker ? "Open" : "Closed" },
    { label: "Core paused", value: corePaused ? "Paused" : "Active" },
  );
  if (coreRefused) rows.push({ label: "Core requests", value: "Refusing requests" });
  const pluginError = strField(d, "plugin_error");
  if (pluginError) rows.push({ label: "Plugin error", value: escapeControl(pluginError) });
  if (pausedUntil) rows.push({ label: "Paused until", value: timestamp(pausedUntil) });
  if (retryAt && retryAt !== pausedUntil) rows.push({ label: "Retry after", value: timestamp(retryAt) });
  if (breakerEdges.length > 0) {
    rows.push({ label: "Gateways with open breaker", value: breakerEdges.map((e) => edgeName(edges, e)).join(", ") });
  }
  if (pausedEdges.length > 0) {
    rows.push({ label: "Paused gateways", value: pausedEdges.map((e) => edgeName(edges, e)).join(", ") });
  }
  if (refusedEdges.length > 0) {
    rows.push({
      label: "Gateways refusing requests",
      value: refusedEdges.map((e) => edgeName(edges, e)).join(", "),
    });
  }
  return rows;
}

function LookupProviderDownSection({
  alert,
  edges,
  kindInfo,
  go,
}: Readonly<{
  alert: Alert;
  edges: EdgeView[] | undefined;
  kindInfo: AlertKindView | undefined;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const providerId = strField(d, "provider") ?? strField(d, "lookup");
  const { providersQuery, knownProvider } = useVerifiedLookupProvider(providerId);
  const statusQuery = useLookupProviderStatus(providerId, undefined, Boolean(knownProvider));
  const rows = buildLookupOutageRows(d, providerId, knownProvider, edges);

  return (
    <>
      <Section
        title="Lookup provider outage (recorded when alert fired)"
        action={
          <AlertLogsLink go={go} alert={alert} search={providerId ?? ""} />
        }
      >
        {rows.length > 0 ? (
          <FactList rows={rows} />
        ) : (
          <p>No structured outage details were recorded with this alert.</p>
        )}
        <ResolutionHint kindInfo={kindInfo} />
      </Section>

      <LiveLookupSenderStatusSection
        status={statusQuery.data}
        statusError={statusQuery.error}
        onRetry={() => void statusQuery.refetch()}
        edges={edges}
      />

      <VerifiedLookupProviderSection
        providerId={providerId}
        knownProvider={knownProvider}
        providersPending={providersQuery.isPending}
        providersError={providersQuery.error}
        onRetryProviders={() => void providersQuery.refetch()}
        go={go}
      />
    </>
  );
}

function LookupProviderAuthFailedSection({
  alert,
  edges,
  kindInfo,
  go,
}: Readonly<{
  alert: Alert;
  edges: EdgeView[] | undefined;
  kindInfo: AlertKindView | undefined;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const providerId = strField(d, "provider") ?? strField(d, "lookup");
  const retryAt = strField(d, "retry_at");
  const failedOnEdges = strArrayField(d, "failed_on_edges");
  const hasCoreFlag = typeof d.failed_on_core === "boolean";
  const { providersQuery, knownProvider } = useVerifiedLookupProvider(providerId);
  const statusQuery = useLookupProviderStatus(providerId, undefined, Boolean(knownProvider));

  const rows: FactRow[] = [];
  if (providerId) {
    rows.push({ label: "Lookup provider", value: escapeControl(knownProvider?.name || providerId) });
  }
  if (hasCoreFlag) {
    rows.push({ label: "Failed on Picket Core", value: d.failed_on_core ? "Yes" : "No" });
  }
  if (failedOnEdges.length > 0) {
    rows.push({
      label: "Failed on gateways",
      value: failedOnEdges.map((eid) => edgeName(edges, eid)).join(", "),
    });
  }
  if (retryAt) rows.push({ label: "Retry after", value: timestamp(retryAt) });

  return (
    <>
      <Section
        title="Authentication failure (recorded when alert fired)"
        action={
          <AlertLogsLink go={go} alert={alert} search={providerId ?? ""} />
        }
      >
        {rows.length > 0 ? (
          <FactList rows={rows} />
        ) : (
          <p>No structured authentication details were recorded with this alert.</p>
        )}
        <ResolutionHint kindInfo={kindInfo} />
      </Section>

      <LiveLookupSenderStatusSection
        status={statusQuery.data}
        statusError={statusQuery.error}
        onRetry={() => void statusQuery.refetch()}
        edges={edges}
        showAuthErrors
      />

      <VerifiedLookupProviderSection
        providerId={providerId}
        knownProvider={knownProvider}
        providersPending={providersQuery.isPending}
        providersError={providersQuery.error}
        onRetryProviders={() => void providersQuery.refetch()}
        go={go}
      />
    </>
  );
}

function buildSelfTestAlertRows(
  d: Record<string, unknown>,
  providerId: string | undefined,
  providerLabel: string | undefined,
  flagged: ReadonlySet<string>,
): FactRow[] {
  const testName = strField(d, "name");
  const expectVerdict = strField(d, "expect");
  const result = strField(d, "result");
  const verdict = strField(d, "verdict");
  const reason = strField(d, "reason");
  const why = strField(d, "why");
  const detail = formatSafeLookupDetail(d.detail);

  const rows: FactRow[] = [];
  if (providerLabel || providerId) {
    rows.push({ label: "Lookup provider", value: escapeControl(providerLabel || providerId || "") });
  }
  if (testName) rows.push({ label: "Test domain", value: displayText(testName, flagged) });
  if (expectVerdict) rows.push({ label: "Expected verdict", value: escapeControl(expectVerdict) });
  if (result) rows.push({ label: "Recorded result", value: escapeControl(label(SELF_TEST_RESULT, result)) });
  if (verdict) rows.push({ label: "Observed verdict", value: escapeControl(verdict) });
  if (reason) rows.push({ label: "Reason", value: escapeControl(reason) });
  if (why) rows.push({ label: "Why", value: escapeControl(why) });
  if (detail) rows.push({ label: "Detail", value: detail });
  return rows;
}

function renderSelfTestFlushControl(params: {
  hasFlushOffer: boolean;
  flushLabel: string;
  providerId: string | undefined;
  providerLabel: string;
  knownProvider: LookupProviderDef | undefined;
  providersPending: boolean;
  providersError: unknown;
  flushing: boolean;
  onFlush: () => Promise<void>;
}) {
  const {
    hasFlushOffer,
    flushLabel,
    providerId,
    providerLabel,
    knownProvider,
    providersPending,
    providersError,
    flushing,
    onFlush,
  } = params;
  if (!hasFlushOffer) {
    return (
      <p>
        Core did not offer a cached-verdict flush for this failure (for example, a call error or timeout rather than a
        wrong verdict).
      </p>
    );
  }
  if (providersPending) {
    return <UnavailableAction reason="Checking whether this lookup provider still exists…">{flushLabel}</UnavailableAction>;
  }
  if (providersError) {
    return (
      <UnavailableAction reason="Could not verify whether this lookup provider still exists. Retry loading providers first.">
        {flushLabel}
      </UnavailableAction>
    );
  }
  if (!providerId || !knownProvider) {
    return (
      <UnavailableAction reason="This lookup provider no longer exists in Core, so its cache cannot be flushed.">
        {flushLabel}
      </UnavailableAction>
    );
  }
  return (
    <Action
      label={flushing ? "Flushing…" : flushLabel}
      hint="Forget this provider’s stored verdicts on Core and every gateway, so that names are looked up again."
      title={`Flush cached verdicts for ${escapeControl(providerLabel)}?`}
      submit="Flush cached verdicts"
      apply={onFlush}
    >
      <p>
        Flush cached verdicts for <strong>{escapeControl(providerLabel)}</strong> on Picket Core and advance the cache
        generation across gateways.
      </p>
    </Action>
  );
}

function LookupSelfTestFailedSection({
  alert,
  edges,
  kindInfo,
  flagged,
  go,
}: Readonly<{
  alert: Alert;
  edges: EdgeView[] | undefined;
  kindInfo: AlertKindView | undefined;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const providerId = strField(d, "provider") ?? strField(d, "lookup");
  const recordedName = strField(d, "provider_name");
  const flushObj = asRecord(d.flush);
  const hasFlushOffer = Boolean(strField(flushObj, "action"));
  const flushLabel = strField(flushObj, "label") ?? "Flush cached verdicts";

  const { providersQuery, knownProvider } = useVerifiedLookupProvider(providerId);
  const statusQuery = useLookupProviderStatus(providerId, undefined, Boolean(knownProvider));
  const flushMutation = useFlushLookupProvider();
  const [flushReceipt, setFlushReceipt] = useState<LookupFlushed | null>(null);
  const [flushError, setFlushError] = useState("");

  const providerLabel = knownProvider?.name || recordedName || providerId || "lookup provider";
  const rows = buildSelfTestAlertRows(d, providerId, knownProvider?.name || recordedName, flagged);
  const liveSelfTest = asRecord(statusQuery.data?.last_self_test);
  const liveResult = strField(liveSelfTest, "result");
  const liveAt = strField(liveSelfTest, "at");
  const liveWhy = strField(liveSelfTest, "why");

  async function runFlush() {
    if (!providerId) return;
    setFlushError("");
    try {
      const res = await flushMutation.mutateAsync(providerId);
      setFlushReceipt(res);
    } catch (e) {
      setFlushError(errorMessage(e));
    }
  }

  return (
    <>
      <Section
        title="Self-test failure (recorded when alert fired)"
        action={
          <AlertLogsLink go={go} alert={alert} search={providerId ?? ""} />
        }
      >
        {rows.length > 0 ? (
          <FactList rows={rows} />
        ) : (
          <p>No structured self-test details were recorded with this alert.</p>
        )}
        <ResolutionHint kindInfo={kindInfo} />
      </Section>

      <Section title="Recovery action">
        <QuickActions>
          {renderSelfTestFlushControl({
            hasFlushOffer,
            flushLabel,
            providerId,
            providerLabel,
            knownProvider,
            providersPending: providersQuery.isPending,
            providersError: providersQuery.error,
            flushing: flushMutation.isPending,
            onFlush: runFlush,
          })}
        </QuickActions>
        {flushError && (
          <Note
            severity="warning"
            title="Could not flush cached verdicts"
            action={
              <button type="button" className="text-link" disabled={flushMutation.isPending} onClick={() => void runFlush()}>
                Retry
              </button>
            }
          >
            <p>{flushError}</p>
          </Note>
        )}
        {flushReceipt && (
          <Note
            severity={flushReceipt.confirmed ? undefined : "warning"}
            title={flushReceipt.confirmed ? "Cache flush confirmed" : "Cache flush requested"}
          >
            <p>
              Generation {escapeControl(flushReceipt.cache_generation.slice(0, 16))}
              {flushReceipt.pending_edges.length > 0
                ? `; waiting on ${flushReceipt.pending_edges.map((eid) => edgeName(edges, eid)).join(", ")}.`
                : " confirmed."}
            </p>
          </Note>
        )}
      </Section>

      {statusQuery.error && (
        <ReadErrorNote
          title="Could not load current live self-test status"
          error={statusQuery.error}
          onRetry={() => void statusQuery.refetch()}
        />
      )}

      {statusQuery.data && (
        <Section title="Current live self-test status">
          <FactList
            rows={[
              { label: "Current provider state", value: lookupStateLabel(statusQuery.data.state) },
              { label: "Latest self-test result", value: liveResult ? escapeControl(label(SELF_TEST_RESULT, liveResult)) : "Not run" },
              ...(liveAt ? [{ label: "Latest self-test time", value: timestamp(liveAt) }] : []),
              ...(liveWhy ? [{ label: "Latest self-test note", value: escapeControl(liveWhy) }] : []),
              {
                label: "Cache flush state",
                value: statusQuery.data.flush_state === "confirmed" ? "Confirmed" : "Pending confirmation",
              },
            ]}
          />
        </Section>
      )}

      <VerifiedLookupProviderSection
        providerId={providerId}
        recordedName={recordedName}
        knownProvider={knownProvider}
        providersPending={providersQuery.isPending}
        providersError={providersQuery.error}
        onRetryProviders={() => void providersQuery.refetch()}
        go={go}
      />
    </>
  );
}

function renderEscapedSteps(raw: unknown): string[] {
  if (typeof raw === "string" && raw.trim().length > 0) return [escapeControl(raw)];
  if (Array.isArray(raw)) {
    return raw.filter((s): s is string => typeof s === "string" && s.trim().length > 0).map(escapeControl);
  }
  return [];
}

function FwAckLateSection({
  alert,
  edges,
  go,
}: Readonly<{
  alert: Alert;
  edges: EdgeView[] | undefined;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const edgeId = alert.edge ?? strField(d, "edge");
  const edge = edges?.find((e) => e.id === edgeId);
  const observed = numField(d, "observed");
  const reports = numField(d, "reports");
  const windowS = numField(d, "window_s");
  const steps = renderEscapedSteps(d.steps);
  const stepsMentionRecovery = steps.some((s) => /5\s+continuous\s+minutes/i.test(s));
  const edgeOnline = Boolean(edge?.status?.online && edgeId);

  const rows: FactRow[] = [
    ...(edgeId ? [{ label: "Gateway", value: edgeName(edges, edgeId) }] : []),
    ...(observed != null ? [{ label: "Late confirmations", value: fmt(observed) }] : []),
    ...(reports != null ? [{ label: "Heartbeats affected", value: fmt(reports) }] : []),
    ...(windowS != null ? [{ label: "Window", value: `${fmt(Math.round(windowS / 60))} min` }] : []),
  ];

  return (
    <>
      <Section
        title="Late firewall confirmations"
        action={
          // Core writes the line for it, not the gateway.
          <HeaderLink link={go.link("diagnostics", "core", edgeId ?? "", undefined, undefined, { ...alertLogRange(alert), component: "gateways" })} label="View logs" />
        }
      >
        <FactList rows={rows} />
        {steps.map((step) => (
          <p key={step}>{step}</p>
        ))}
        {!stepsMentionRecovery && (
          <p>
            This alert updates in place for this gateway and resolves automatically after 5 continuous minutes of
            healthy heartbeats with no late firewall confirmations.
          </p>
        )}
      </Section>
      <Section title="Affected gateway and logs">
        {edgeId && <AlertGatewayRow edgeId={edgeId} edges={edges} go={go} />}
        <LinkRow
          go={go}
          page="diagnostics"
          id={edgeOnline && edgeId ? diagEdgeRouteId(edgeId) : "core"}
          search={edgeOnline ? "" : (edgeId ?? "")}
          filters={{ ...alertLogRange(alert), ...(edgeOnline ? { process: "helper" } : {}) }}
          label={edgeOnline ? `Gateway helper logs · ${edgeName(edges, edgeId)}` : "Search Core logs"}
          meta="Diagnostics"
          icon={<ScrollText size={16} />}
        />
      </Section>
    </>
  );
}

function buildSecurityAlertFacts(
  detail: AlertDetail,
  edges: EdgeView[] | undefined,
  d: Record<string, unknown>,
  edgeId: string | undefined,
  queryName: string | undefined,
  groupedDomain: string | undefined,
  flagged: ReadonlySet<string>,
): FactRow[] {
  const { alert } = detail;
  const deviceMac = strField(d, "device");
  const sourceAddr = strField(d, "source_addr");
  const profileId = strField(d, "profile");
  const rows: FactRow[] = [];
  if (queryName && groupedDomain) {
    rows.push(
      { label: "Query name", value: formatZoneDisplay(queryName, flagged) },
      { label: "Domain", value: formatZoneDisplay(groupedDomain, flagged) },
    );
  } else if (queryName) {
    rows.push({ label: "Domain", value: formatZoneDisplay(queryName, flagged) });
  }
  rows.push(
    { label: "Occurrences", value: fmt(alert.count) },
    { label: "First seen", value: timestamp(alert.first_seen) },
    { label: "Last seen", value: relativeTime(alert.last_seen) },
  );
  if (edgeId) rows.push({ label: "Gateway", value: edgeName(edges, edgeId) });
  if (deviceMac) rows.push({ label: "Device MAC", value: escapeControl(deviceMac) });
  if (detail.device_id) rows.push({ label: "Controller device ID", value: escapeControl(detail.device_id) });
  if (sourceAddr) rows.push({ label: "Source address", value: escapeControl(sourceAddr) });
  if (profileId) rows.push({ label: "Profile", value: <ProfileName id={profileId} /> });
  if (detail.device_context) {
    rows.push({
      label: "Device context at first alert",
      value: (
        <span className="context-device">
          <DeviceArt device={{ name: detail.device_context.name ?? "" }} thumbnail={detail.device_context.icon} size={20} />
          {deviceContextLine(detail.device_context)}
        </span>
      ),
    });
  }
  return rows;
}

function buildReplayFilters(
  replayWindow: ReplayWindow,
  edgeId: string | undefined,
  options: { deviceId?: string; sourceAddr?: string; qname?: string },
): LiveFilters {
  const filters: LiveFilters = {};
  if (replayWindow.from && replayWindow.to) {
    filters.from = replayWindow.from;
    filters.to = replayWindow.to;
  }
  if (edgeId) filters.edge = edgeId;
  if (options.deviceId) filters.device = options.deviceId;
  else if (options.sourceAddr) filters.source_addr = options.sourceAddr;
  if (options.qname) {
    filters.qname = options.qname;
    filters.match = "suffix";
  }
  return filters;
}

function normalizeDomainOrRoot(raw: string | undefined): string | undefined {
  if (raw === ".") return ".";
  return stripTrailingDots(raw);
}

function SecurityEvidenceRetentionNotes({
  alertKind,
  evidenceRetained,
  unrecordedAnswers,
  keepsEvidence,
}: Readonly<{
  alertKind: string;
  evidenceRetained: boolean | undefined;
  unrecordedAnswers: number | undefined;
  keepsEvidence: boolean;
}>) {
  // Core groups answers without a query record in a separate alert. A device
  // alert can have copies even when the profile logged only problem queries.
  const unrecorded = unrecordedAnswers != null && unrecordedAnswers > 0;
  return (
    <>
      {alertKind === "category_answered" && evidenceRetained === false && (
        <Note title={unrecorded ? "Query logging did not retain evidence" : "Query evidence may be incomplete"}>
          <p>
            {unrecorded
              ? "There are no query copies for these answers."
              : "Some matching answers may still have copies."}
            {!unrecorded && keepsEvidence && " Check Recorded evidence for available copies."}
            {" "}To record all future queries, set Query log to All queries on the relevant profile.
          </p>
        </Note>
      )}
      {unrecorded && (
        <Note title="Answers without retained query records">
          <p>
            {fmt(unrecordedAnswers)} matching {unrecordedAnswers === 1 ? "answer had" : "answers had"} no retained
            query record at match time, so no specific client query record is linked for those occurrences.
          </p>
        </Note>
      )}
    </>
  );
}

interface ProviderAttributionEntry {
  provider: string;
  providerName?: string;
  category?: string;
  score?: number;
  reason?: string;
  detail?: string;
  cached?: boolean;
  obtainedAt?: string;
  blockSource?: string;
  answers?: number;
  unrecordedAnswers?: number;
  evidenceRetained?: boolean;
}

function parseCategoryBlockedProviders(rawProviders: unknown): ProviderAttributionEntry[] {
  if (!Array.isArray(rawProviders)) return [];
  const out: ProviderAttributionEntry[] = [];
  for (const raw of rawProviders) {
    const rec = asRecord(raw);
    const provider = strField(rec, "provider");
    if (!provider) continue;
    out.push({
      provider,
      category: strField(rec, "category"),
      score: numField(rec, "score"),
      reason: strField(rec, "reason"),
      detail: formatSafeLookupDetail(rec.detail),
      cached: typeof rec.cached === "boolean" ? rec.cached : undefined,
    });
  }
  return out;
}

function parseCategoryAnsweredProvider(d: Record<string, unknown>): ProviderAttributionEntry[] {
  if (strField(d, "by") !== "provider") return [];
  const provider = strField(d, "provider");
  if (!provider) return [];
  return [
    {
      provider,
      providerName: strField(d, "provider_name"),
      score: numField(d, "score"),
      reason: strField(d, "reason"),
      detail: formatSafeLookupDetail(d.detail),
      obtainedAt: strField(d, "obtained_at"),
      blockSource: strField(d, "block_source"),
      answers: numField(d, "answers"),
      unrecordedAnswers: numField(d, "unrecorded_answers"),
      evidenceRetained: typeof d.evidence_retained === "boolean" ? d.evidence_retained : undefined,
    },
  ];
}

function parseProviderAttribution(kind: string, d: Record<string, unknown>): ProviderAttributionEntry[] {
  if (kind === "category_blocked") return parseCategoryBlockedProviders(d.providers);
  if (kind === "category_answered") return parseCategoryAnsweredProvider(d);
  return [];
}

function buildAttributionRows(entry: ProviderAttributionEntry): FactRow[] {
  const rows: FactRow[] = [];
  if (entry.category) rows.push({ label: "Category", value: escapeControl(entry.category) });
  if (entry.score !== undefined) rows.push({ label: "Score", value: String(entry.score) });
  if (entry.reason) rows.push({ label: "Reason", value: escapeControl(entry.reason) });
  if (entry.detail) rows.push({ label: "Detail", value: entry.detail });
  if (entry.cached !== undefined) {
    rows.push({ label: "Verdict source", value: entry.cached ? "Cached verdict" : "Live lookup" });
  }
  if (entry.obtainedAt) rows.push({ label: "Verdict obtained", value: timestamp(entry.obtainedAt) });
  if (entry.blockSource) rows.push({ label: "Block source", value: escapeControl(entry.blockSource) });
  if (entry.answers !== undefined) rows.push({ label: "Matching answers", value: fmt(entry.answers) });
  if (entry.unrecordedAnswers !== undefined && entry.unrecordedAnswers > 0) {
    rows.push({ label: "Unrecorded answers", value: fmt(entry.unrecordedAnswers) });
  }
  if (entry.evidenceRetained !== undefined) {
    rows.push({ label: "Full query logging", value: entry.evidenceRetained ? "Yes" : "Unconfirmed" });
  }
  return rows;
}

function renderProviderAttributionHeader(
  entry: ProviderAttributionEntry,
  providers: readonly LookupProviderDef[] | undefined,
  providersError: unknown,
  go: Go,
) {
  const known = providers?.find((p) => p.id === entry.provider);
  const label = escapeControl(known?.name || entry.providerName || entry.provider);
  if (known) {
    return (
      <LinkRow
        go={go}
        page="lookups"
        id={entry.provider}
        label={label}
        meta="Lookup provider"
        icon={<Radar size={16} />}
      />
    );
  }
  const deleted = providers !== undefined && !providersError;
  return (
    <p>
      <strong>{label}</strong>
      {deleted && <small> · Deleted lookup provider ({escapeControl(entry.provider)})</small>}
    </p>
  );
}

function SecurityProviderAttributionSection({
  kind,
  entries,
  go,
}: Readonly<{
  kind: string;
  entries: readonly ProviderAttributionEntry[];
  go: Go;
}>) {
  const providersQuery = useEntities("lookup-providers", { enabled: entries.length > 0 });
  if (entries.length === 0) return null;
  const title = kind === "category_blocked" ? "Lookup provider verdicts" : "Lookup provider attribution";

  return (
    <Section title={title}>
      {providersQuery.error && (
        <ReadErrorNote
          title="Could not verify lookup providers"
          error={providersQuery.error}
          onRetry={() => void providersQuery.refetch()}
        />
      )}
      {entries.map((entry, idx) => {
        const rows = buildAttributionRows(entry);
        return (
          <div key={`${entry.provider}:${idx}`} className="live-subcard">
            {renderProviderAttributionHeader(entry, providersQuery.data, providersQuery.error, go)}
            {rows.length > 0 && <FactList rows={rows} />}
          </div>
        );
      })}
    </Section>
  );
}

/** The name that was asked for, and the domain that the alert groups it under. */
function trafficNames(d: Record<string, unknown>) {
  return {
    rawQueryName: normalizeDomainOrRoot(strField(d, "name") ?? strField(d, "qname")),
    rawDomain: normalizeDomainOrRoot(strField(d, "domain") ?? strField(d, "zone")),
  };
}

function SecurityAlertSection({
  detail,
  edges,
  knownDevices,
  kindInfo,
  keepsEvidence,
  coverageState,
  flagged,
  selectCopy,
  go,
}: Readonly<{
  detail: AlertDetail;
  edges: EdgeView[] | undefined;
  knownDevices: readonly KnownDevice[] | undefined;
  kindInfo: AlertKindView | undefined;
  keepsEvidence: boolean;
  coverageState: ReplayCoverageState;
  flagged: ReadonlySet<string>;
  selectCopy: SelectCopy;
  go: Go;
}>) {
  const { alert } = detail;
  const d = asRecord(alert.details);
  const providerAttribution = parseProviderAttribution(alert.kind, d);
  const edgeId = alert.edge ?? strField(d, "edge");
  const { rawQueryName, rawDomain } = trafficNames(d);
  const queryName = rawQueryName ?? rawDomain;
  const groupedDomain =
    rawDomain && rawQueryName && rawDomain.toLowerCase() !== rawQueryName.toLowerCase() ? rawDomain : undefined;
  const recordId = strField(d, "record");
  const sourceAddr = strField(d, "source_addr");
  const deviceMac = strField(d, "device");
  const deviceId = detail.device_id ?? undefined;
  const deviceLabel = escapeControl(detail.device_context?.name || deviceMac || deviceId || "");
  const unrecordedAnswers = numField(d, "unrecorded_answers");
  const evidenceRetained = typeof d.evidence_retained === "boolean" ? d.evidence_retained : undefined;
  const verifiedDevice = resolveVerifiedDeviceTarget({
    edgeId,
    deviceId,
    mac: deviceMac,
    knownDevices,
    edges,
  });

  const replayWindow = buildReplayWindow(alert, d, coverageState, true);
  // Without a name to search for, the whole log of a device would hide the match among its other queries.
  const clientReplayWindow = buildReplayWindow(alert, d, coverageState, false);
  const replayMeta = replayMetaLabels(alert, d, replayWindow.status, clientReplayWindow.status);
  const showReplayLinks = replayWindow.status !== "pending";
  const replayableQueryName = queryName && queryName !== "." ? queryName : undefined;
  const nameReplayFilters = replayableQueryName
    ? buildReplayFilters(replayWindow, edgeId, { deviceId, sourceAddr, qname: replayableQueryName })
    : undefined;
  const domainReplayFilters =
    groupedDomain && groupedDomain !== "." ? buildReplayFilters(replayWindow, edgeId, { qname: groupedDomain }) : undefined;
  const clientReplayFilters =
    deviceId || sourceAddr ? buildReplayFilters(clientReplayWindow, edgeId, { deviceId, sourceAddr }) : undefined;
  const rows = buildSecurityAlertFacts(detail, edges, d, edgeId, queryName, groupedDomain, flagged);

  return (
    <>
      <Section
        title="Security finding"
        action={
          keepsEvidence ? (
            <HeaderLink link={selectCopy.link(recordId ?? null)} label="Recorded evidence" icon={FileText} />
          ) : undefined
        }
      >
        <FactList rows={rows} />
        <SecurityEvidenceRetentionNotes
          alertKind={alert.kind}
          evidenceRetained={evidenceRetained}
          unrecordedAnswers={unrecordedAnswers}
          keepsEvidence={keepsEvidence}
        />
        <ResolutionHint kindInfo={kindInfo} />
      </Section>

      {alert.kind === "dnssec_bogus" && <DnssecBogusDetailsBlock alert={alert} flagged={flagged} go={go} />}
      {alert.kind === "upstream_disagrees" && <UpstreamDisagreesDetailsBlock alert={alert} flagged={flagged} go={go} />}
      <SecurityProviderAttributionSection kind={alert.kind} entries={providerAttribution} go={go} />

      <Section title="Investigation links">
        {coverageState.status === "pending" && <Loading layout="text">Checking query log retention…</Loading>}
        {coverageState.status === "error" && (
          <ReadErrorNote
            title="Could not check query log retention"
            error={coverageState.error}
            detail={
              "Interval replay bounds are unavailable until retention coverage loads; scoped searches below open recent retained queries" +
              (keepsEvidence ? ", and preserved copies remain in Recorded evidence." : ".")
            }
            onRetry={coverageState.retry}
          />
        )}
        {replayWindow.status === "expired" && replayWindow.retainedFrom && (
          <Note title="Original query interval expired">
            <p>
              Retained query logs start at {timestamp(replayWindow.retainedFrom)}. Queries from the alert's original
              interval have expired, so the links below open retained queries for the same scope
              {keepsEvidence ? "; preserved copies remain in Recorded evidence." : "."}
            </p>
          </Note>
        )}
        <VerifiedQueryLink
          recordId={recordId}
          label={queryName ? `Recorded query · ${displayText(queryName, flagged)}` : `Query ${escapeControl(recordId ?? "")}`}
          meta="Verified query record"
          checkingText={`Checking whether recorded query ${escapeControl(recordId ?? "")} is still retained…`}
          expiredTitle="Recorded query expired from query log"
          expiredNote={`Query ${escapeControl(recordId ?? "")} has aged out of the query log.`}
          errorTitle="Could not verify recorded query"
          keepsEvidence={keepsEvidence}
          selectCopy={selectCopy}
          go={go}
        />
        {showReplayLinks && queryName && nameReplayFilters && (
          <LinkRow
            go={go}
            page="queries"
            filters={nameReplayFilters}
            label={`Open in Queries · ${displayText(queryName, flagged)}`}
            meta={replayMeta.name}
            icon={<Search size={16} />}
          />
        )}
        {showReplayLinks && groupedDomain && domainReplayFilters && (
          <LinkRow
            go={go}
            page="queries"
            filters={domainReplayFilters}
            label={`Queries under domain · ${displayText(groupedDomain, flagged)}`}
            meta={replayMeta.domain}
            icon={<Globe size={16} />}
          />
        )}
        {showReplayLinks && clientReplayFilters && (
          <LinkRow
            go={go}
            page="queries"
            filters={clientReplayFilters}
            label={deviceId ? `Device queries · ${deviceLabel}` : `Address queries · ${escapeControl(sourceAddr ?? "")}`}
            meta={replayMeta.client}
            icon={<Search size={16} />}
          />
        )}
        {verifiedDevice && (
          <LinkRow
            go={go}
            page={verifiedDevice.page}
            id={verifiedDevice.id}
            label={escapeControl(verifiedDevice.label)}
            meta={verifiedDevice.meta}
            icon={verifiedDevice.page === "clients" ? <Monitor size={16} /> : <Router size={16} />}
          />
        )}
        {edgeId && <AlertGatewayRow edgeId={edgeId} edges={edges} go={go} />}
        <TrafficAlertRelatedPolicyLinks alert={alert} go={go} />
        {alert.bundle && (
          <VerifiedEntityRow kind="bundles" id={alert.bundle} page="bundles" meta="Bundle" icon={<Layers size={16} />} go={go} />
        )}
      </Section>
    </>
  );
}

/** The plugin that an alert is about. A failing provider's can be one in the place of a built-in module. */
const pluginOf = (alert: Alert) =>
  recordedIdOf(alert, "plugin_missing", "module") ??
  recordedIdOf(alert, "plugin_crashing", "module") ??
  // Once the built-in module has taken over, there is no plugin any more.
  (asRecord(alert.details).runs === "built_in" ? undefined : recordedIdOf(alert, "built_in_module", "module")) ??
  recordedIdOf(alert, "feed_provider_down", "plugin_in_place_of");

/** A plugin by its name, once it is known. */
function usePluginName(module: string | undefined): string {
  return usePlugins({ enabled: module !== undefined }).data?.items.find((p) => p.module === module)?.name ?? module ?? "";
}

function AlertPluginRow({ module, go }: Readonly<{ module: string; go: Go }>) {
  const name = usePluginName(module);
  return <LinkRow go={go} page="plugins" id={module} label={escapeControl(name)} meta="Plugin" icon={<Puzzle size={16} />} />;
}

function AlertPluginInPlace({ module }: Readonly<{ module: string }>) {
  return <PluginInPlace name={usePluginName(module)} />;
}

/** The providers of a `plugin_missing` alert, whose plugin alone says whether they are of feeds or of lookups, or of a `plugin_crashing` one. */
function WaitingProviderRows({ alert, go }: Readonly<{ alert: Alert; go: Go }>) {
  const crashing = alert.kind === "plugin_crashing";
  const plugins = usePlugins({ enabled: !crashing });
  const providers = asAlertDetails(alert.details).providers ?? [];
  if (!crashing && plugins.isPending) return null;
  if (!crashing && !plugins.data) return <p>{providers.map((p) => escapeControl(p.name)).join(", ")}</p>;
  const kind = crashing ? "lookup" : plugins.data?.items.find((p) => p.module === pluginOf(alert))?.kind;
  return providers.map((p) =>
    kind === "lookup" ? (
      <VerifiedEntityRow key={p.id} kind="lookup-providers" id={p.id} page="lookups" meta="Lookup provider" icon={<Radar size={16} />} go={go} />
    ) : (
      // A plugin that isn't listed any more has no providers left.
      <VerifiedEntityRow
        key={p.id}
        kind="feed-providers"
        id={p.id}
        page="providers"
        meta={kind ? "Feed provider" : "Provider"}
        icon={<FolderGit2 size={16} />}
        go={go}
      />
    ),
  );
}

function AlertRelatedItems({
  alert,
  edges,
  lookupProviderId,
  isCrosscheckPaused,
  go,
}: Readonly<{
  alert: Alert;
  edges: EdgeView[] | undefined;
  lookupProviderId: string | undefined;
  isCrosscheckPaused: boolean;
  go: Go;
}>) {
  const networkId = alertNetworkId(alert.details);
  const hasNetwork = Boolean(alert.edge && networkId);
  const queueId = recordedIdOf(alert, "sqs_queue_down", "queue");
  const groupId = recordedIdOf(alert, "edge_upstream_down", "key");
  const plugin = pluginOf(alert);
  const hasRelated = Boolean(
    alert.edge ||
      hasNetwork ||
      alert.bundle ||
      lookupProviderId ||
      queueId ||
      groupId ||
      isCrosscheckPaused ||
      alert.feed ||
      alert.feed_provider ||
      plugin ||
      alert.kind === "safety_check_incomplete",
  );
  if (!hasRelated) return null;
  const inPlaceOf = recordedIdOf(alert, "feed_provider_down", "plugin_in_place_of");
  return (
    <Section title="Related">
      {inPlaceOf && <AlertPluginInPlace module={inPlaceOf} />}
      {alert.edge && <AlertGatewayRow edgeId={alert.edge} edges={edges} go={go} />}
      {alert.edge && networkId && <AlertNetworkLinkRow edgeId={alert.edge} networkId={networkId} go={go} />}
      {alert.bundle && (
        <VerifiedEntityRow kind="bundles" id={alert.bundle} page="bundles" meta="Bundle" icon={<Layers size={16} />} go={go} />
      )}
      {lookupProviderId && (
        <VerifiedEntityRow kind="lookup-providers" id={lookupProviderId} page="lookups" meta="Lookup provider" icon={<Radar size={16} />} go={go} />
      )}
      {queueId && (
        <VerifiedEntityRow kind="sqs-queues" id={queueId} page="queues" meta="SQS queue" icon={<Inbox size={16} />} go={go} />
      )}
      {groupId && (
        <VerifiedEntityRow kind="upstream-groups" id={groupId} page="groups" meta="Upstream group" icon={<Globe size={16} />} go={go} />
      )}
      {isCrosscheckPaused && (
        <LinkRow
          go={go}
          page="settings"
          id="crosscheck"
          label="Independent DNS check settings"
          meta="Settings"
          icon={<ScrollText size={16} />}
        />
      )}
      {alert.feed && (
        <VerifiedEntityRow kind="feeds" id={alert.feed} page="feeds" meta="Feed" icon={<List size={16} />} go={go} />
      )}
      {alert.feed_provider && (
        <VerifiedEntityRow kind="feed-providers" id={alert.feed_provider} page="providers" meta="Feed provider" icon={<FolderGit2 size={16} />} go={go} />
      )}
      {plugin && <AlertPluginRow module={plugin} go={go} />}
      {(alert.kind === "plugin_missing" || alert.kind === "plugin_crashing") && <WaitingProviderRows alert={alert} go={go} />}
      {alert.kind === "feed_added" && alert.feed_provider && (
        <LinkRow
          go={go}
          page="providers"
          id={alert.feed_provider}
          tab="Files"
          label="Review discovered feeds"
          meta="Provider Files"
          icon={<FolderGit2 size={16} />}
        />
      )}
      {alert.kind === "safety_check_incomplete" && (
        <LinkRow
          go={go}
          page="settings"
          id="safety"
          label="Safety checks settings"
          meta="Settings"
          icon={<Settings size={16} />}
        />
      )}
    </Section>
  );
}

/** What the check behind an `edge_external_health_failed` alert reported: its failures, else its summary. */
function reportedFailures(alert: Alert): string[] {
  if (alert.kind !== "edge_external_health_failed") return [];
  const report = asRecord(asRecord(alert.details).detail);
  const failures = Array.isArray(report.failures) && report.failures.length > 0 ? report.failures : [report.summary];
  return [...new Set(wholeFailures(failures.filter((f): f is string => typeof f === "string" && f.length > 0)))];
}

/** Why a plugin can't run, or which file somebody uploaded. */
function pluginRows(alert: Alert): FactRow[] {
  if (!pluginOf(alert) && alert.kind !== "built_in_module") return [];
  return [["reason", "Reason"], ["version", "Version"], ["file", "File"]].flatMap(([field = "", label = ""]) => {
    const value = strField(asRecord(alert.details), field);
    return value ? [{ label, value: escapeControl(value) }] : [];
  });
}

/** What held a plugin's lookups back at its last crash. */
function crashRows(alert: Alert): FactRow[] {
  if (alert.kind !== "plugin_crashing") return [];
  const d = asRecord(alert.details);
  const [crashes, waiting, again] = [numField(d, "crashes"), numField(d, "lookups_waiting"), strField(d, "asked_again_at")];
  return [
    ...(crashes === undefined ? [] : [{ label: "Crashes", value: fmt(crashes) }]),
    ...(waiting === undefined ? [] : [{ label: "Lookups waiting after the last crash", value: fmt(waiting) }]),
    ...(again ? [{ label: "Asked again after", value: timestamp(again) }] : []),
  ];
}

/** How many names an `edge_names_skipped` alert is about, and since when. */
function skippedNames(alert: Alert): FactRow[] {
  const { skipped, since } = asRecord(alert.details);
  if (alert.kind !== "edge_names_skipped" || typeof skipped !== "number" || typeof since !== "string") return [];
  return [
    { label: "Names skipped", value: fmt(skipped) },
    { label: "Skipped since", value: timestamp(since) },
  ];
}

/** On one alert of a device or domain that has as many of its kind as Core keeps for one. */
function OmittedNote({ alert }: Readonly<{ alert: Alert }>) {
  if (!alert.omitted_since) return null;
  return (
    <Note severity="warning" title="Some alerts were left out">
      <p>
        Core keeps a limited number of alerts of one kind for a device or domain. This one reached it on{" "}
        {timestamp(alert.omitted_since)}, and some new alerts were left out since. Those that exist still count
        repeats. Delete some to make room. Resolving them is not enough.
      </p>
    </Note>
  );
}

function GenericAlertSummary({
  alert,
  edges,
  kindInfo,
  go,
  omitSteps = false,
}: Readonly<{
  alert: Alert;
  edges: EdgeView[] | undefined;
  kindInfo?: AlertKindView;
  go: Go;
  omitSteps?: boolean;
}>) {
  const edge = edges?.find((e) => e.id === alert.edge);
  const d = asAlertDetails(alert.details);
  const lastError = typeof d.last_error === "string" && d.last_error.length > 0 ? d.last_error : undefined;
  const failures = reportedFailures(alert);
  const lookupProviderId = lookupProviderIdOf(alert, d);
  const isCrosscheckPaused = alert.kind === "crosscheck_paused";
  const networkId = alertNetworkId(alert.details);
  const rows: FactRow[] = [
    { label: "Kind", value: escapeControl(kindInfo?.title || alert.kind) },
    { label: "Area", value: label(ALERT_AREA, alert.area) },
    { label: "Occurrences", value: fmt(alert.count) },
    { label: "First seen", value: timestamp(alert.first_seen) },
    { label: "Last seen", value: relativeTime(alert.last_seen) },
    ...skippedNames(alert),
  ];
  if (alert.edge) rows.push({ label: "Gateway", value: edgeName(edges, alert.edge) });
  if (!omitSteps && networkId) {
    rows.push({ label: "Network", value: <AlertNetworkName edgeId={alert.edge} networkId={networkId} /> });
  }
  if (alert.bundle) rows.push({ label: "Bundle", value: <EntityName kind="bundles" id={alert.bundle} noun="bundle" /> });
  if (alert.feed) rows.push({ label: "Feed", value: <EntityName kind="feeds" id={alert.feed} noun="feed" /> });
  if (alert.kind === "feed_files_failing" && Array.isArray(d.files)) {
    const names = d.files.map(escapeControl);
    rows.push({ label: "Files", value: firstNames(names, { shown: names.length, all: Math.max(d.count ?? 0, names.length), sentence: true }) });
  }
  rows.push(...pluginRows(alert), ...crashRows(alert));

  return (
    <>
      {lastError && (
        <Note severity={alert.state === "open" ? "warning" : undefined} title="Last error">
          <p>{escapeControl(lastError)}</p>
        </Note>
      )}
      {failures.length > 0 && (
        <Note severity={alert.state === "open" ? "warning" : undefined} title="What the check reported">
          <ul>
            {failures.map((failure) => (
              <li key={failure}>{escapeControl(failure)}</li>
            ))}
          </ul>
        </Note>
      )}
      <Section
        title="Alert summary"
        action={
          <HeaderLink link={go.link(...logsLinkArgs(edge, alert))} label="View logs" />
        }
      >
        <FactList rows={rows} />
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      {!omitSteps && <AlertStepsSection steps={d.steps} />}
      <AlertRelatedItems
        alert={alert}
        edges={edges}
        lookupProviderId={lookupProviderId}
        isCrosscheckPaused={isCrosscheckPaused}
        go={go}
      />
    </>
  );
}

/** The connection behind a `blocked_name_reached` alert, and the rule that blocks its name. */
function BlockedNameReachedSection({ alert, flagged, go }: Readonly<{ alert: Alert; flagged: ReadonlySet<string>; go: Go }>) {
  const d = asRecord(alert.details);
  const [name, server, source, profile, bundle, rule, last] = [
    "name",
    "server",
    "source_addr",
    "profile",
    "bundle",
    "key",
    "last",
  ].map((field) => strField(d, field));
  const rows: FactRow[] = [];
  if (name) rows.push({ label: "Name", value: displayText(name, flagged) });
  if (server) rows.push({ label: "Server", value: escapeControl(server) });
  if (typeof d.port === "number") rows.push({ label: "Port", value: String(d.port) });
  if (source) rows.push({ label: "Device's address", value: escapeControl(source) });
  if (profile) rows.push({ label: "Profile", value: <a className="text-link" {...go.link("profiles", profile)}><ProfileName id={profile} /></a> });
  if (bundle) rows.push({ label: "Blocked by bundle", value: <EntityName kind="bundles" id={bundle} noun="bundle" link={go.link("bundles", bundle)} /> });
  if (rule) rows.push({ label: "Rule", value: displayText(rule, flagged) });
  if (last) rows.push({ label: "Latest connection", value: timestamp(last) });
  if (rows.length === 0) return null;
  return (
    <Section title="Connection">
      <FactList rows={rows} />
    </Section>
  );
}

function AlertStateAction({
  alert,
  busy,
  onAction,
}: Readonly<{
  alert: Alert;
  busy: boolean;
  onAction: (kind: "resolve" | "reopen", id: number) => void;
}>) {
  if (alert.state === "open") {
    return (
      <ActionHint hint="Mark this alert as resolved. It can return if the cause continues.">
        <button
          type="button"
          className="action secondary"
          disabled={busy}
          onClick={() => onAction("resolve", alert.id)}
        >
          <Check /> Resolve
        </button>
      </ActionHint>
    );
  }
  if (alert.resolved_by_hand) {
    return (
      <ActionHint hint="Move this alert back to the open list for further investigation.">
        <button
          type="button"
          className="action secondary"
          disabled={busy}
          onClick={() => onAction("reopen", alert.id)}
        >
          <RotateCcw /> Reopen
        </button>
      </ActionHint>
    );
  }
  return (
    <UnavailableAction reason="Only alerts resolved by hand can be reopened.">
      <RotateCcw /> Reopen
    </UnavailableAction>
  );
}

/** What its kind offers to do about the alert, before it is resolved or reopened. */
function AlertKindActions({
  alert,
  flagged,
  onError,
  go,
}: Readonly<{ alert: Alert; flagged: ReadonlySet<string>; onError: (message: string) => void; go: Go }>) {
  if (alert.kind === "feed_held") return <FeedHeldAlertActions alert={alert} onError={onError} />;
  const d = asRecord(alert.details);
  const record = strField(d, "record");
  if (alert.kind === "possible_overblock") {
    // An alert of an earlier release names only the records of its first queries. The last hit can be one of them.
    const last = objArray(d, "examples").find((e) => e.at === d.last_hit_at && e.value === asRecord(d.hop).value);
    const recorded = record ?? strField(last ?? {}, "record");
    return (
      <>
        <OverblockPolicyActions alert={alert} flagged={flagged} />
        <IgnoreRecordedRule record={recorded} go={go} />
      </>
    );
  }
  const { rawQueryName, rawDomain } = trafficNames(d);
  return (
    <>
      <TrafficAlertPolicyActions alert={alert} exactName={rawQueryName} groupedDomain={rawDomain} flagged={flagged} />
      {/* A block by a lookup provider has no rule. */}
      {alert.kind === "category_blocked" && d.feeds !== undefined && <IgnoreRecordedRule record={record} go={go} />}
    </>
  );
}

function AlertKindBody({
  detail,
  edges,
  knownDevices,
  kindInfo,
  keepsEvidence,
  coverageState,
  flagged,
  selectCopy,
  go,
}: Readonly<{
  detail: AlertDetail;
  edges: EdgeView[] | undefined;
  knownDevices: readonly KnownDevice[] | undefined;
  kindInfo: AlertKindView | undefined;
  keepsEvidence: boolean;
  coverageState: ReplayCoverageState;
  flagged: ReadonlySet<string>;
  selectCopy: SelectCopy;
  go: Go;
}>) {
  const a = detail.alert;
  if (a.kind === "picket_rules_off") return <PicketRulesOffSection alert={a} kindInfo={kindInfo} go={go} />;
  switch (a.kind) {
    case "edge_activation_failed":
      return <ActivationFailureSection alert={a} history={detail.history} edges={edges} go={go} />;
    case "feed_held":
      return <FeedHeldAlertSection alert={a} kindInfo={kindInfo} go={go} />;
    case "feed_rules_dropped":
      return <FeedRulesDroppedSection alert={a} kindInfo={kindInfo} flagged={flagged} go={go} />;
    case "feed_redirect_added":
      return <FeedRedirectAddedSection alert={a} kindInfo={kindInfo} flagged={flagged} go={go} />;
    case "broad_allow":
    case "broad_block":
      return <BroadRuleSection alert={a} kindInfo={kindInfo} flagged={flagged} go={go} />;
    case "ui_auth_failures":
      return <UiAuthFailuresSection alert={a} kindInfo={kindInfo} go={go} />;
    case "edge_key_mismatch":
      return <EdgeKeyMismatchSection alert={a} edges={edges} kindInfo={kindInfo} go={go} />;
    case "upstream_invalid_spike":
      return <UpstreamInvalidSpikeSection alert={a} edges={edges} kindInfo={kindInfo} go={go} />;
    case "transition_false_allow":
    case "transition_false_block":
      return (
        <TransitionFindingSection
          alert={a}
          edges={edges}
          kindInfo={kindInfo}
          keepsEvidence={keepsEvidence}
          go={go}
        />
      );
    case "feed_added":
    case "feed_limit_reached":
      return <FeedAddedSection alert={a} kindInfo={kindInfo} go={go} />;
    case "bundle_build_failed":
      return <BundleBuildFailedSection alert={a} kindInfo={kindInfo} go={go} />;
    case "safety_finding":
    case "allow_override":
      return <SafetyFindingSection alert={a} kindInfo={kindInfo} flagged={flagged} go={go} />;
    case "safety_check_incomplete":
      return <SafetyCheckIncompleteSection alert={a} kindInfo={kindInfo} go={go} />;
    case "bundle_guardrail":
      return <BundleGuardrailSection alert={a} kindInfo={kindInfo} flagged={flagged} go={go} />;
    case "possible_overblock":
      return <PossibleOverblockSection alert={a} kindInfo={kindInfo} flagged={flagged} go={go} />;
    case "dnssec_unavailable":
      return <DnssecUnavailableSection alert={a} kindInfo={kindInfo} go={go} />;
    case "crosscheck_paused":
      return <CrosscheckPausedSection alert={a} kindInfo={kindInfo} flagged={flagged} go={go} />;
    case "proxy_unreachable":
    case "edge_proxy_unreachable":
      return <ProxyUnreachableSection alert={a} edges={edges} kindInfo={kindInfo} go={go} />;
    case "lanca_listener_other_root":
      return <LanCaListenerAlertSection alert={a} edges={edges} kindInfo={kindInfo} go={go} />;
    case "trust_store_certificate_expiring":
    case "trust_store_certificate_expired":
      return <TrustStoreExpirySection alert={a} kindInfo={kindInfo} go={go} />;
    case "dns_redirect_repaired":
    case "dns_redirect_exposure":
      return (
        <>
          <DnsRedirectAlertSection alert={a} />
          <GenericAlertSummary alert={a} edges={edges} kindInfo={kindInfo} go={go} omitSteps />
        </>
      );
    case "network_cleanup_failed":
      return (
        <>
          <NetworkCleanupFailedSection alert={a} />
          <GenericAlertSummary alert={a} edges={edges} kindInfo={kindInfo} go={go} omitSteps />
        </>
      );
    case "guard_missing":
      return (
        <>
          <Section title="Picket Guard">
            <p>Picket Guard installation was confirmed absent on this gateway.</p>
          </Section>
          <GenericAlertSummary alert={a} edges={edges} kindInfo={kindInfo} go={go} omitSteps />
        </>
      );
    case "blocked_name_reached":
      return (
        <>
          <BlockedNameReachedSection alert={a} flagged={flagged} go={go} />
          <GenericAlertSummary alert={a} edges={edges} kindInfo={kindInfo} go={go} />
        </>
      );
    case "temporary_allow_refused":
      return (
        <RefusedAllowSection detail={detail} edges={edges} knownDevices={knownDevices} flagged={flagged} go={go} />
      );
    case "lookup_provider_down":
      return <LookupProviderDownSection alert={a} edges={edges} kindInfo={kindInfo} go={go} />;
    case "lookup_provider_auth_failed":
      return <LookupProviderAuthFailedSection alert={a} edges={edges} kindInfo={kindInfo} go={go} />;
    case "lookup_self_test_failed":
      return <LookupSelfTestFailedSection alert={a} edges={edges} kindInfo={kindInfo} flagged={flagged} go={go} />;
    case "edge_fw_ack_late":
      return <FwAckLateSection alert={a} edges={edges} go={go} />;
    case "unifi_member_without_client":
      return (
        <>
          <UnifiLeftBehindMemberships key={a.id} alert={a} edges={edges} />
          <GenericAlertSummary alert={a} edges={edges} kindInfo={kindInfo} go={go} omitSteps />
        </>
      );
    default:
      if (SECURITY_TRAFFIC_KINDS.has(a.kind)) {
        return (
          <SecurityAlertSection
            detail={detail}
            edges={edges}
            knownDevices={knownDevices}
            kindInfo={kindInfo}
            keepsEvidence={keepsEvidence}
            coverageState={coverageState}
            flagged={flagged}
            selectCopy={selectCopy}
            go={go}
          />
        );
      }
      return <GenericAlertSummary alert={a} edges={edges} kindInfo={kindInfo} go={go} />;
  }
}

function AlertInspectorBody({
  validId,
  detail,
  isPending,
  isError,
  error,
  onRetry,
  edges,
  knownDevices,
  kindInfo,
  coverageState,
  flagged,
  actionError,
  onActionError,
  busy,
  onAction,
  selectedEvidenceRecord,
  selectCopy,
  tab,
  setTab,
  go,
}: Readonly<{
  validId: boolean;
  detail: AlertDetail | undefined;
  isPending: boolean;
  isError: boolean;
  error: unknown;
  onRetry: () => void;
  edges: EdgeView[] | undefined;
  knownDevices: readonly KnownDevice[] | undefined;
  kindInfo: AlertKindView | undefined;
  coverageState: ReplayCoverageState;
  flagged: ReadonlySet<string>;
  actionError: string;
  onActionError: (message: string) => void;
  busy: boolean;
  onAction: (kind: "resolve" | "reopen" | "delete", id: number) => Promise<void>;
  selectedEvidenceRecord: string | null | undefined;
  selectCopy: SelectCopy;
  tab: string;
  setTab: SelectTab;
  go: Go;
}>) {
  if (!validId) {
    return (
      <div className="tab-body">
        <Note severity="warning" title="Invalid alert ID">
          <p>Alert IDs must be positive integers.</p>
        </Note>
      </div>
    );
  }
  if (isPending) {
    return (
      <Panels tab={tab} setTab={setTab} items={loadingPanels(["Overview", "History"], tab, "Loading alert details…")} />
    );
  }
  if (!detail) {
    return (
      <div className="tab-body">
        <ReadErrorNote severity="critical" title="Could not load alert" error={error} inCard onRetry={onRetry} />
      </div>
    );
  }
  const a = detail.alert;
  const sev = asSeverity(a.severity);
  const open = a.state === "open";
  const displayTitle = displayText(a.title, flagged);
  // Single source of truth: honour the Core alert-kinds catalogue when loaded; fall back only while loading.
  const keepsEvidence = kindInfo ? kindInfo.keeps_evidence : FALLBACK_EVIDENCE_KINDS.has(a.kind);
  const showEvidenceTab = keepsEvidence || tab === "Recorded evidence" || selectedEvidenceRecord != null;

  const overview = (
    <>
      {isError && (
        <ReadErrorNote title="Could not refresh alert" error={error} onRetry={onRetry} />
      )}
      <Identity
        icon={
          <div className={"emblem " + alertColour({ severity: sev, state: a.state })}>
            <AlertIcon severity={sev} state={a.state} />
          </div>
        }
        title={displayTitle}
      >
        <State tone={open ? "amber" : "green"}>{alertStateLabel(open, a.resolved_by_hand)}</State> · {capitalise(a.severity)} ·{" "}
        {relativeTime(a.last_seen)}
      </Identity>

      {actionError && (
        <div role="alert">
          <Note severity="warning" title="Action failed">
            <p>{actionError}</p>
          </Note>
        </div>
      )}

      <QuickActions>
        <AlertKindActions key={a.id} alert={a} flagged={flagged} onError={onActionError} go={go} />
        <AlertStateAction alert={a} busy={busy} onAction={(kind, id) => void onAction(kind, id)} />
      </QuickActions>

      <OmittedNote alert={a} />

      <AlertKindBody
        detail={detail}
        edges={edges}
        knownDevices={knownDevices}
        kindInfo={kindInfo}
        keepsEvidence={keepsEvidence}
        coverageState={coverageState}
        flagged={flagged}
        selectCopy={selectCopy}
        go={go}
      />

      <div className="delete-row">
        <Action
          danger
          label="Delete"
          title="Delete this alert?"
          submit="Delete alert"
          apply={() => onAction("delete", a.id)}
        >
          <p>{displayTitle}</p>
          <p>Its history and evidence will be removed. The cause can still trigger another alert.</p>
        </Action>
      </div>
    </>
  );

  const historyPanel = (
    <AlertHistoryPanel
      key="history"
      detail={detail}
      edges={edges}
      keepsEvidence={keepsEvidence}
      selectCopy={selectCopy}
      go={go}
    />
  );

  const panels: PanelItem[] = [
    { label: "Overview", content: overview },
    ...(showEvidenceTab
      ? [
          {
            label: "Recorded evidence" as const,
            content: (
              <LiveAlertEvidence
                key={`evidence-${a.id}`}
                alert={a}
                keepsEvidence={kindInfo?.keeps_evidence}
                flagged={flagged}
                selectedRecordId={tab === "Recorded evidence" ? selectedEvidenceRecord : null}
                selectCopy={selectCopy}
                go={go}
              />
            ),
          },
        ]
      : []),
    { label: "History", content: historyPanel },
  ];

  return <Panels tab={tab} setTab={setTab} items={panels} />;
}

export function LiveAlertInspector({
  alertId,
  tab,
  selectedCopy,
  selectCopy,
  setTab,
  go,
  dismiss,
}: Readonly<{
  alertId: string;
  tab: string;
  selectedCopy: string | null | undefined;
  selectCopy: SelectCopy;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}>) {
  const { notify } = useLiveSession();
  const edgesQuery = useEdges();
  // Recorded evidence stays fixed, but its verified device links follow current inventory.
  useControllerStatus();
  const knownDevicesQuery = useKnownDevices();
  const kindsQuery = useAlertKinds();
  const openAlertsQuery = useOpenAlertsPreview(100);
  const coverageQuery = useQuery({
    queryKey: qk.coverage,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/coverage", { signal })),
    retry: false,
  });
  const numericId = Number(alertId);
  const validId = Number.isSafeInteger(numericId) && numericId > 0;

  const detailQuery = useQuery({
    queryKey: qk.alert(numericId),
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/alerts/{id}", { params: { path: { id: numericId } }, signal })),
    enabled: validId,
  });

  const [actionError, setActionError] = useState("");

  const resolveMutation = useAlertMutation((id: number) =>
    request("POST", `/alerts/${id}/resolve`, { body: {} }),
  );
  const reopenMutation = useAlertMutation((id: number) =>
    request("POST", `/alerts/${id}/reopen`, { body: {} }),
  );
  const deleteMutation = useAlertMutation((id: number) =>
    request("DELETE", `/alerts/${id}`),
  );

  const busy = resolveMutation.isPending || reopenMutation.isPending || deleteMutation.isPending;
  const detailAlert = detailQuery.data?.alert;
  const kindInfo = detailAlert ? kindsQuery.data?.find((k) => k.kind === detailAlert.kind) : undefined;
  const flagged = useMemo(() => {
    const list: Alert[] = [...(openAlertsQuery.data?.items ?? [])];
    if (detailAlert) list.push(detailAlert);
    return flaggedDomainsOf(list);
  }, [openAlertsQuery.data?.items, detailAlert]);

  let coverageState: ReplayCoverageState;
  if (coverageQuery.data) {
    coverageState = { status: "ready", data: coverageQuery.data };
  } else if (coverageQuery.isError) {
    coverageState = {
      status: "error",
      error: coverageQuery.error,
      retry: () => void coverageQuery.refetch(),
    };
  } else {
    coverageState = { status: "pending" };
  }

  async function runAction(kind: "resolve" | "reopen" | "delete", id: number) {
    setActionError("");
    try {
      if (kind === "resolve") {
        await resolveMutation.mutateAsync(id);
        notify("Alert resolved");
      } else if (kind === "reopen") {
        await reopenMutation.mutateAsync(id);
        notify("Alert reopened");
      } else {
        await deleteMutation.mutateAsync(id);
        go.list();
        notify("Alert deleted");
      }
    } catch (e) {
      const msg = mapWriteError(e).message;
      setActionError(msg);
      if (kind === "delete") throw new Error(msg, { cause: e });
    }
  }

  return (
    <InspectorShell title="Alert details" dismiss={dismiss}>
      <AlertInspectorBody
        validId={validId}
        detail={detailQuery.data}
        isPending={detailQuery.isPending}
        isError={detailQuery.isError}
        error={detailQuery.error}
        onRetry={() => void detailQuery.refetch()}
        edges={edgesQuery.data}
        knownDevices={knownDevicesQuery.data}
        kindInfo={kindInfo}
        coverageState={coverageState}
        flagged={flagged}
        actionError={actionError}
        onActionError={setActionError}
        busy={busy}
        onAction={runAction}
        selectedEvidenceRecord={selectedCopy}
        selectCopy={selectCopy}
        tab={tab}
        setTab={setTab}
        go={go}
      />
    </InspectorShell>
  );
}

function matchesAlertSearch(
  alert: Alert,
  needle: string,
  kindTitle: string | undefined,
  gatewayName: string | undefined,
): boolean {
  if (!needle) return true;
  const rawNeedle = unfangDomain(needle);
  return [
    String(alert.id),
    alert.title,
    alert.kind,
    kindTitle,
    alert.edge,
    gatewayName,
    alert.bundle,
    alert.feed,
    alert.feed_provider,
    alert.area,
    alert.severity,
    alert.type,
  ]
    .filter((v): v is string => typeof v === "string")
    .some((v) => v.toLowerCase().includes(rawNeedle));
}

type AlertStateFilter = "all" | "open" | "resolved";
type AlertTypeFilter = "all" | "security" | "operational";
type AlertAreaFilter = "all" | "health" | "lists" | "traffic";

function asAlertState(value: string | undefined): AlertStateFilter {
  if (value === "all" || value === "resolved") return value;
  return "open";
}

function asAlertTypeFilter(value: string | undefined): AlertTypeFilter {
  if (value === "security" || value === "operational") return value;
  return "all";
}

function asAlertSeverityFilter(value: string | undefined): "all" | AlertSeverity {
  if (value === "critical" || value === "warning" || value === "info") return value;
  return "all";
}

function asAlertAreaFilter(value: string | undefined): AlertAreaFilter {
  if (value === "health" || value === "lists" || value === "traffic") return value;
  return "all";
}

function AlertCountsBar({
  counts,
  isError,
  error,
  onRetry,
  stateFilter,
}: Readonly<{
  counts: AlertCounts | undefined;
  isError: boolean;
  error: unknown;
  onRetry: () => void;
  stateFilter: AlertStateFilter;
}>) {
  let scopeLabel = "alerts";
  if (stateFilter === "open") scopeLabel = "open alerts";
  else if (stateFilter === "resolved") scopeLabel = "resolved alerts";
  if (!counts && !isError) {
    return (
      <div className="log-gap">
        All {scopeLabel}: <Loading layout="text">Loading alert counts…</Loading>
      </div>
    );
  }
  if (!counts) {
    return (
      <PageReadGap error={error}>
        <ReadErrorNote title="Exact alert counts unavailable" error={error} onRetry={onRetry} />
      </PageReadGap>
    );
  }
  const crit = counts.by_severity.critical ?? 0;
  const warn = counts.by_severity.warning ?? 0;
  const info = counts.by_severity.info ?? 0;
  return (
    <div className="log-gap">
      <output aria-label="Alert counts">
        All {scopeLabel}: <strong>{fmt(counts.total)}</strong> ({fmt(crit)} critical · {fmt(warn)} warning ·{" "}
        {fmt(info)} info)
      </output>
    </div>
  );
}

function alertListEmptyMessage(filter: AlertFilter, loadedCount: number, hasSearch: boolean, hasNextPage: boolean): string {
  if (loadedCount === 0 || !hasSearch) {
    const { state, ...others } = filter;
    return ["No", Object.keys(others).length > 0 && "matching", state, "alerts."].filter(Boolean).join(" ");
  }
  if (hasNextPage) {
    return `No matching alerts in the ${fmt(loadedCount)} loaded alerts — load more to search further alerts.`;
  }
  return `No matching alerts in the ${fmt(loadedCount)} loaded alerts.`;
}

/** How many resolved alerts a search finds under the list's other filters, and whether there can be more. */
function useResolvedMatches({ state, ...others }: AlertFilter, needle: string, matches: (alert: Alert) => boolean) {
  const enabled = needle.length > 0 && state !== undefined;
  const found = useResolvedAlerts(others, enabled).data;
  return { count: enabled ? (found?.items.filter(matches).length ?? 0) : 0, more: found?.truncated ?? false };
}

function alertListPagerSummary(
  visibleCount: number,
  loadedCount: number,
  hasSearch: boolean,
  hasNextPage: boolean,
): string {
  if (hasSearch) {
    const suffix = hasNextPage ? " (load more to search further alerts)" : "";
    return `Showing ${fmt(visibleCount)} of ${fmt(loadedCount)} loaded alerts${suffix}`;
  }
  const noun = visibleCount === 1 ? "alert" : "alerts";
  const suffix = hasNextPage ? " (more available)" : "";
  return `Showing ${fmt(visibleCount)} ${noun}${suffix}`;
}

function buildAlertFilter(
  stateFilter: AlertStateFilter,
  typeFilter: AlertTypeFilter,
  severityFilter: "all" | AlertSeverity,
  areaFilter: AlertAreaFilter,
  edge: string | undefined,
): AlertFilter {
  const out: AlertFilter = {};
  if (edge) out.edge = edge;
  if (stateFilter !== "all") out.state = stateFilter;
  if (typeFilter !== "all") out.type = typeFilter;
  if (severityFilter !== "all") out.severity = severityFilter;
  if (areaFilter !== "all") out.area = areaFilter;
  return out;
}

function indexKindTitles(kinds: readonly AlertKindView[] | undefined): Map<string, string> {
  const map = new Map<string, string>();
  for (const k of kinds ?? []) map.set(k.kind, k.title);
  return map;
}

function indexEdgeNames(edges: readonly EdgeView[] | undefined): Map<string, string> {
  const map = new Map<string, string>();
  for (const e of edges ?? []) {
    if (e.id && e.name) map.set(e.id, e.name);
  }
  return map;
}

function AlertListRow({
  alert,
  selected,
  flagged,
  edges,
  rowLink,
}: Readonly<{
  alert: Alert;
  selected: boolean;
  flagged: ReadonlySet<string>;
  edges: readonly EdgeView[] | undefined;
  rowLink: (id: string) => LinkProps;
}>) {
  const sev = asSeverity(alert.severity);
  const id = String(alert.id);
  const open = alert.state === "open";
  return (
    <ListRow
      selected={selected}
      link={rowLink(id)}
      icon={<AlertIcon severity={sev} state={alert.state} size={16} />}
      name={displayText(alert.title, flagged)}
    >
      <td className="col-secondary">{label(SEVERITY, sev)}</td>
      <td>
        <State tone={open ? "amber" : "green"}>{alertStateLabel(open, alert.resolved_by_hand, true)}</State>
        {alert.omitted_since && <State tone="amber">More left out</State>}
        <small className="alert-severity">{label(SEVERITY, sev)}</small>
      </td>
      <td className="col-secondary">{fmt(alert.count)}</td>
      <td className="col-secondary">{edgeName(edges, alert.edge)}</td>
      <td>{relativeTime(alert.last_seen, undefined, { inline: true })}</td>
    </ListRow>
  );
}

export function LiveAlertsPage({
  selectedId,
  rowLink,
  search,
  filters,
  onRouteChange,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  search: string;
  filters?: LiveFilters;
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }) => void;
}>) {
  const stateFilter = asAlertState(filters?.state);
  const typeFilter = asAlertTypeFilter(filters?.type);
  const severityFilter = asAlertSeverityFilter(filters?.severity);
  const areaFilter = asAlertAreaFilter(filters?.area);
  const edge = filters?.edge;

  const filter = useMemo<AlertFilter>(
    () => buildAlertFilter(stateFilter, typeFilter, severityFilter, areaFilter, edge),
    [stateFilter, typeFilter, severityFilter, areaFilter, edge],
  );

  const alertsQuery = useAlerts(filter);
  // By default the list itself holds these alerts.
  const listsAllOpen = stateFilter === "open" && Object.keys(filter).length === 1;
  const openAlertsQuery = useOpenAlertsPreview(100, !listsAllOpen);
  const edgesQuery = useEdges();
  const kindsQuery = useAlertKinds();
  const countsState = stateFilter === "all" ? undefined : stateFilter;
  const countsQuery = useAlertCounts(countsState);

  const allItems = useMemo(() => alertsQuery.data?.pages.flatMap((p) => p.items) ?? [], [alertsQuery.data]);
  const kindTitleByKind = useMemo(() => indexKindTitles(kindsQuery.data), [kindsQuery.data]);
  const edgeNameById = useMemo(() => indexEdgeNames(edgesQuery.data), [edgesQuery.data]);
  // Keep flagged domains from open alerts even when the list is filtered to another area/state.
  const flagged = useMemo(
    () => flaggedDomainsOf([...(openAlertsQuery.data?.items ?? []), ...allItems]),
    [openAlertsQuery.data?.items, allItems],
  );
  const needle = search.trim().toLowerCase();
  const matches = useCallback(
    (a: Alert) =>
      matchesAlertSearch(a, needle, kindTitleByKind.get(a.kind), a.edge ? edgeNameById.get(a.edge) : undefined),
    [needle, kindTitleByKind, edgeNameById],
  );
  const visible = useMemo(() => allItems.filter(matches), [allItems, matches]);
  const resolved = useResolvedMatches(filter, needle, matches);

  const hasSearch = needle.length > 0;
  const emptyMessage = alertListEmptyMessage(filter, allItems.length, hasSearch, alertsQuery.hasNextPage);
  const showResolved = stateFilter === "open" && resolved.count > 0 && (
    <WaysOn
      ways={[
        {
          label: `Show ${fmt(resolved.count)}${resolved.more ? "+" : ""} resolved ${resolved.count === 1 ? "match" : "matches"}`,
          go: () => onRouteChange({ filters: cleanLiveFilters({ ...filters, state: "resolved" }) }),
        },
      ]}
    />
  );
  // The link above promised matches, which can be on a later page.
  const { hasNextPage, isFetching, error: failed, fetchNextPage } = alertsQuery;
  const findsMore =
    stateFilter === "resolved" && resolved.count > 0 && visible.length === 0 && hasNextPage && !isFetching && !failed;
  useEffect(() => {
    if (findsMore) void fetchNextPage();
  }, [findsMore, fetchNextPage]);

  const pagerSummary = alertListPagerSummary(visible.length, allItems.length, hasSearch, alertsQuery.hasNextPage);

  return (
    <ListPage
      label="Alerts"
      className="alerts"
      tools={
        <ListFilters
          filters={filters}
          onChange={onRouteChange}
          search={{ label: "Filter loaded alerts", value: search }}
          items={[
            { kind: "state", param: "state", value: stateFilter, all: "all", initial: "open", options: options(ALERT_STATE) },
            { kind: "type", param: "type", value: typeFilter, all: "all", options: options(ALERT_TYPE) },
            { kind: "severity", param: "severity", value: severityFilter, all: "all", options: options(SEVERITY) },
            { kind: "area", param: "area", value: areaFilter, all: "all", options: options(ALERT_AREA) },
            ...(edgeNameById.size > 1 || edge
              ? [
                  {
                    kind: "gateway",
                    param: "edge",
                    value: edge ?? "",
                    options: [...edgeNameById].map(([value, name]) => ({ value, label: escapeControl(name) })),
                  } as const,
                ]
              : []),
          ]}
        />
      }
      notes={
        <>
          <AlertCountsBar
            counts={countsQuery.data}
            isError={countsQuery.isError}
            error={countsQuery.error}
            onRetry={() => void countsQuery.refetch()}
            stateFilter={stateFilter}
          />
          <PageReadNote query={alertsQuery} severity="critical" title="Could not load alerts" />
        </>
      }
      columns={[
        "Alert",
        { name: "Severity", className: "col-secondary" },
        { name: "State", className: "col-status" },
        { name: "Occurrences", className: "col-secondary" },
        { name: "Gateway", className: "col-secondary" },
        { name: "Last seen", className: "col-time" },
      ]}
      query={alertsQuery}
      loading="Loading alerts…"
      empty={
        visible.length === 0 && (
          <>
            {emptyMessage} {showResolved}
          </>
        )
      }
      count={pagerSummary}
      more={
        <div className="live-banner-actions">
          {visible.length > 0 && showResolved}
          {alertsQuery.hasNextPage && (
            <button
              type="button"
              className="action secondary"
              disabled={alertsQuery.isFetching}
              aria-busy={alertsQuery.isFetchingNextPage}
              onClick={() => void alertsQuery.fetchNextPage()}
            >
              {alertsQuery.isFetchingNextPage ? "Loading…" : "Load more"}
            </button>
          )}
        </div>
      }
    >
      {visible.map((a) => (
        <AlertListRow
          key={a.id}
          alert={a}
          selected={selectedId === String(a.id)}
          flagged={flagged}
          edges={edgesQuery.data}
          rowLink={rowLink}
        />
      ))}
    </ListPage>
  );
}
