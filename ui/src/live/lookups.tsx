import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode, type SyntheticEvent } from "react";
import { Dialog } from "@base-ui/react/dialog";
import { ArrowUpRight, Eraser, FlaskConical, Globe, Plus, Radar, X } from "lucide-react";
import { StaleEntity, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useReferences, useSecrets } from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import {
  resolveLookupDraft,
  useFlushEdgeLookup,
  useFlushLookupProvider,
  useLookupModules,
  useLookupProviderLogs,
  useLookupProviderResolved,
  useLookupProviderStatus,
  useLookupProvidersStatus,
  useTestLookupProvider,
} from "@/api/queries/lookups";
import type {
  AsyncLookup,
  BundleDef,
  EdgeView,
  LogRecord,
  LookupFlushRecord,
  LookupFlushed,
  LookupInstance,
  LookupModuleInfo,
  LookupProviderDef,
  LookupProviderStatus,
  LookupProviderStatusSummary,
  LookupView,
  ProxyDef,
  ResolvedView,
  SecretView,
  SelfTestView,
  TrustStoreDef,
  UpstreamDef,
  UpstreamGroupDef,
} from "@/api/types";
import { LOOKUP_PROVIDER_LAYERS, overIntent, sameJson } from "@/features/lists/inherit";
import { asReason, reasonWords } from "@/features/queries/reason";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { generateEntityId } from "@/lib/ids";
import { escapeControl } from "@/lib/text";
import { useShellOverlay } from "../../console/overlay-context";
import {
  Action,
  FactList,
  Identity,
  InlineEdit,
  LinkRow,
  ListSearch,
  Note,
  Panels,
  QuickActions,
  Section,
  State,
  UnavailableAction,
  type FactRow,
  SavingFields,
} from "../../console/primitives";
import { fmt, lowerLabel, names, pages, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { isLookupProviderSync } from "./dns-groups";
import { lookupDnsRuleIds } from "./finder-index";
import {
  asRecord,
  asString,
  liveListCount,
  lookupStateLabel,
  lookupStateTone,
  omitKey,
  shouldSelectLiveRow,
  useLatestAsync,
} from "./helpers";
import {
  LookupFormFields,
  buildLookupPayload,
  deleteNested,
  emptyLookupIntent,
  lookupIntentFromResolved,
  mapLookupWriteErrors,
  resetIntentPath,
  setNested,
  validateLookupDraft,
  type HeaderDraft,
  type LookupChoiceQueryState,
  type LookupIntentDraft,
  type LookupPresetRef,
} from "./lookup-editor";
import { useLiveSession } from "./provider";
import {
  EntityConflictBanner,
  InspectorErrorState,
  LiveDeleteSection,
  LiveReferences,
  SavedWarningsNote,
  outcomeWarningMessages,
} from "./references";
import { isResourceConflict, mapWriteError } from "./write-feedback";

const pendingCreateWarnings = new Map<string, string[]>();

function comparableLookupStored(raw: unknown): Record<string, unknown> {
  // Exclude volatile server-managed fields updated asynchronously by self-tests or cache flushes.
  return omitKey(omitKey(asRecord(raw), "last_self_test"), "cache_generation");
}

function degradedMessage(status: LookupProviderStatus): { severity: "critical" | "warning"; title: string; body: ReactNode } {
  const retryPart = status.retry_at ? <> Next retry at {timestamp(status.retry_at)}.</> : null;
  // The state outlasts the pause: it stays until the provider answers a call.
  const pauseEnded = " The pause has ended, but the provider hasn’t answered a lookup since.";
  switch (status.state) {
    case "invalid_credentials":
      return {
        severity: "critical",
        title: "Invalid credentials",
        body: "Live requests are paused because the provider rejected authentication or a referenced secret is missing. Update the credentials to resume automatically. Cached verdicts remain available.",
      };
    case "rate_limited":
      return {
        severity: "warning",
        title: "Rate limited",
        body: <>The provider rate limited requests.{retryPart ?? pauseEnded} Cached verdicts remain available.</>,
      };
    case "refused":
      return {
        severity: "warning",
        title: "Provider refusing requests",
        body: <>The provider repeatedly refused requests.{retryPart ?? pauseEnded} Cached verdicts remain available.</>,
      };
    case "breaker_open":
      return {
        severity: "warning",
        title: "Circuit breaker open",
        body: <>Requests are paused after repeated transport errors.{retryPart} Cached verdicts remain available.</>,
      };
    default:
      return { severity: "warning", title: "Degraded", body: retryPart };
  }
}

function LookupAlertBanner({ status, go }: Readonly<{ status: LookupProviderStatus; go: Go }>) {
  const alerts = status.open_alerts;
  const primaryId = alerts[0]?.id ?? status.open_alert_id;
  if (status.state === "active" && alerts.length === 0) return null;

  const info = degradedMessage(status);
  return (
    <Note
      severity={status.state === "active" ? "warning" : info.severity}
      title={status.state === "active" ? "Open provider alerts" : info.title}
      action={
        primaryId != null ? (
          <a className="text-link" {...go.link("alerts", String(primaryId))}>
            Open alert <ArrowUpRight size={14} />
          </a>
        ) : undefined
      }
    >
      {status.state !== "active" && <p>{info.body}</p>}
      {alerts.length > 0 && (
        <ul>
          {alerts.map((a) => (
            <li key={a.id}>
              <a className="text-link" {...go.link("alerts", String(a.id))}>
                {escapeControl(a.title)}
              </a>
            </li>
          ))}
        </ul>
      )}
    </Note>
  );
}

interface EdgeFlushOp {
  status: "requested" | "error";
  requestId?: string;
  error?: string;
}

function edgeDisplayName(edgeId: string, edges: readonly EdgeView[], edgesLoaded: boolean): string {
  const found = edges.find((e) => e.id === edgeId);
  if (found) return escapeControl(found.name || edgeId);
  return edgesLoaded ? `Unavailable gateway (${escapeControl(edgeId)})` : escapeControl(edgeId);
}

function instanceName(inst: LookupInstance, edges: readonly EdgeView[], edgesLoaded: boolean): string {
  if (inst.where === "core") return "Picket Core";
  return edgeDisplayName(inst.where, edges, edgesLoaded);
}

function renderEdgeFlushStatus(
  edgeId: string,
  inst: LookupInstance,
  op: EdgeFlushOp | undefined,
  flushHistory: readonly LookupFlushRecord[],
): ReactNode {
  if (op?.requestId) {
    const matched = flushHistory.find(
      (rec) => rec.scope === "edge" && rec.edge === edgeId && rec.request_id === op.requestId,
    );
    if (matched) {
      if (matched.confirmed) {
        return (
          <State tone="green">
            Confirmed {matched.confirmed_at ? relativeTime(matched.confirmed_at) : ""}
          </State>
        );
      }
      return (
        <State tone="amber">
          Pending confirmation ({escapeControl(op.requestId.slice(0, 8))})
        </State>
      );
    }
    if (op.status === "requested") {
      return <State tone="blue">Requested ({escapeControl(op.requestId.slice(0, 8))})</State>;
    }
  }
  if (inst.flush_state === "confirmed") {
    return <State tone="green">Confirmed</State>;
  }
  return <State tone="amber">Pending confirmation</State>;
}

function LookupInstanceCard({
  providerName,
  inst,
  edges,
  edgesLoaded,
  flushHistory,
  op,
  submitting,
  onEdgeFlush,
}: Readonly<{
  providerName: string;
  inst: LookupInstance;
  edges: readonly EdgeView[];
  edgesLoaded: boolean;
  flushHistory: readonly LookupFlushRecord[];
  op: EdgeFlushOp | undefined;
  submitting: boolean;
  onEdgeFlush: (edgeId: string) => Promise<void>;
}>) {
  const isEdge = inst.where !== "core";
  const displayName = instanceName(inst, edges, edgesLoaded);
  const totalCache = inst.cache_hits + inst.set_hits + inst.cache_misses;
  const hitRate = totalCache > 0 ? `${(((inst.cache_hits + inst.set_hits) * 100) / totalCache).toFixed(1)}%` : "—";
  const rows: FactRow[] = [
    {
      label: "State",
      value: (
        <span>
          <State tone={lookupStateTone(inst.state)}>{lookupStateLabel(inst.state)}</State>
          {!inst.online ? " · Offline" : ""}
        </span>
      ),
    },
    { label: "Calls", value: fmt(inst.calls) },
    { label: "Cache hit rate", value: `${hitRate} (${fmt(inst.cache_hits + inst.set_hits)} hits / ${fmt(inst.cache_misses)} misses)` },
    { label: "Errors / Timeouts", value: `${fmt(inst.errors)} / ${fmt(inst.timeouts)}` },
    { label: "Rate limited / Refused / Auth", value: `${fmt(inst.rejected)} / ${fmt(inst.refused)} / ${fmt(inst.auth_errors)}` },
    {
      label: "Cache flush",
      value: renderEdgeFlushStatus(inst.where, inst, op, flushHistory),
    },
  ];
  if (inst.retry_at) rows.push({ label: "Next retry", value: timestamp(inst.retry_at) });

  return (
    <div className="live-subcard">
      <div className="provider-order">
        <strong>{displayName}</strong>
        {isEdge && inst.online && (
          <Action
            label={submitting ? "Clearing…" : "Clear gateway cache"}
            title={`Clear gateway cache on ${displayName}?`}
            submit="Clear gateway cache"
            apply={() => onEdgeFlush(inst.where)}
          >
            <p>
              Clear only <strong>{displayName}</strong>’s local verdict cache for{" "}
              <strong>{escapeControl(providerName)}</strong>? Picket Core’s verdict store and other gateways are not
              cleared.
            </p>
          </Action>
        )}
        {isEdge && !inst.online && (
          <UnavailableAction reason="Gateway is offline. Reconnect this gateway to clear its local cache, or use Clear cache above to advance the cache generation across all targets.">
            Clear gateway cache
          </UnavailableAction>
        )}
      </div>
      <FactList rows={rows} />
      {op?.status === "error" && op.error && (
        <Note
          severity="warning"
          title={`Could not clear cache on ${displayName}`}
          action={
            <button
              type="button"
              className="text-link"
              disabled={submitting}
              onClick={() => void onEdgeFlush(inst.where)}
            >
              Retry
            </button>
          }
        >
          <p>{op.error}</p>
        </Note>
      )}
    </div>
  );
}

function LookupInstancesSection({
  providerId,
  providerName,
  instances,
  edges,
  edgesLoaded,
  flushHistory,
  edgeFlushOps,
  flushingEdges,
  onEdgeFlush,
}: Readonly<{
  providerId: string;
  providerName: string;
  instances: LookupInstance[];
  edges: readonly EdgeView[];
  edgesLoaded: boolean;
  flushHistory: readonly LookupFlushRecord[];
  edgeFlushOps: Readonly<Record<string, EdgeFlushOp>>;
  flushingEdges: ReadonlySet<string>;
  onEdgeFlush: (edgeId: string) => Promise<void>;
}>) {
  return (
    <Section title="Sender activity">
      {instances.length === 0 ? (
        <p>No active instances reported yet.</p>
      ) : (
        instances.map((inst) => (
          <LookupInstanceCard
            key={`${providerId}:${inst.where}`}
            providerName={providerName}
            inst={inst}
            edges={edges}
            edgesLoaded={edgesLoaded}
            flushHistory={flushHistory}
            op={edgeFlushOps[inst.where]}
            submitting={flushingEdges.has(inst.where)}
            onEdgeFlush={onEdgeFlush}
          />
        ))
      )}
    </Section>
  );
}

function pickNewerSelfTest(local: SelfTestView | null, server: unknown): Record<string, unknown> {
  const srv = asRecord(server);
  if (!local) return srv;
  const loc = asRecord(local);
  const locMs = Date.parse(asString(loc.at));
  const srvMs = Date.parse(asString(srv.at));
  if (Number.isFinite(srvMs) && (!Number.isFinite(locMs) || srvMs >= locMs)) return srv;
  return loc;
}

function selfTestResultTone(result: string): string {
  if (result === "pass") return "green";
  if (result === "wrong" || result === "error") return "red";
  return "amber";
}

function buildSelfTestRows(
  configuredName: string,
  configured: Record<string, unknown>,
  latest: Record<string, unknown>,
): FactRow[] {
  const rows: FactRow[] = [
    { label: "Test domain", value: escapeControl(configuredName) },
    { label: "Expected verdict", value: escapeControl(asString(configured.expect) || "—") },
  ];
  const result = asString(latest.result);
  if (!result) return rows;
  rows.push(
    { label: "Last result", value: <State tone={selfTestResultTone(result)}>{escapeControl(result)}</State> },
    { label: "Observed verdict", value: escapeControl(asString(latest.verdict) || "—") },
  );
  const reason = asString(latest.reason);
  if (reason) rows.push({ label: "Reason", value: escapeControl(reason) });
  const whyText = asString(latest.why);
  if (whyText) rows.push({ label: "Detail", value: escapeControl(whyText) });
  const at = asString(latest.at);
  if (at) rows.push({ label: "Tested", value: relativeTime(at) });
  const nextAt = asString(latest.next_at);
  if (nextAt) rows.push({ label: "Next scheduled", value: timestamp(nextAt) });
  return rows;
}

function SelfTestSection({
  providerId,
  status,
  lastResult,
  testError,
  testReloading,
  testing,
  onTest,
}: Readonly<{
  providerId: string;
  status: LookupProviderStatus;
  lastResult: SelfTestView | null;
  testError: string;
  testReloading: boolean;
  testing: boolean;
  onTest: () => void;
}>) {
  const configured = asRecord(status.self_test);
  const configuredName = asString(configured.name);
  const latest = pickNewerSelfTest(lastResult, status.last_self_test);

  return (
    <Section title="Self-test">
      {configuredName ? (
        <FactList rows={buildSelfTestRows(configuredName, configured, latest)} />
      ) : (
        <p>No self-test configured for {escapeControl(providerId)}. Configure a test domain in Settings to enable live tests.</p>
      )}
      {configuredName && (
        <QuickActions>
          <button type="button" className="action secondary" disabled={testing} onClick={onTest}>
            <FlaskConical size={14} /> {testing ? "Testing…" : "Test now"}
          </button>
        </QuickActions>
      )}
      {testError && (
        <Note
          severity="warning"
          title={testReloading ? "Provider is reloading" : "Self-test failed"}
          action={
            testReloading ? (
              <button type="button" className="text-link" disabled={testing} onClick={onTest}>
                Retry test
              </button>
            ) : undefined
          }
        >
          <p>{testError}</p>
        </Note>
      )}
    </Section>
  );
}

function formatLatencyFact(latency: LookupProviderStatus["latency_ms"]): string | null {
  if (!latency) return null;
  const parts: string[] = [];
  if (typeof latency.p50 === "number" && Number.isFinite(latency.p50)) parts.push(`p50 ${latency.p50.toFixed(1)} ms`);
  if (typeof latency.p99 === "number" && Number.isFinite(latency.p99)) parts.push(`p99 ${latency.p99.toFixed(1)} ms`);
  return parts.length > 0 ? parts.join(" · ") : null;
}

function formatQueueBreakdown(byReason: LookupProviderStatus["queue_by_reason"] | undefined): string | null {
  if (!byReason) return null;
  const entries = Object.entries(byReason).filter(([, count]) => count > 0);
  if (entries.length === 0) return null;
  return entries.map(([reason, count]) => `${escapeControl(reason.replaceAll("_", " "))}: ${fmt(count)}`).join(" · ");
}

function formatFlushHistoryLabel(
  rec: LookupFlushRecord,
  edges: readonly EdgeView[],
  edgesLoaded: boolean,
): string {
  if (rec.scope === "edge" && rec.edge) {
    const gw = edgeDisplayName(rec.edge, edges, edgesLoaded);
    const ref = rec.request_id ? `req ${escapeControl(rec.request_id.slice(0, 8))}` : escapeControl(rec.cache_generation.slice(0, 8));
    return `${gw} (${ref})`;
  }
  return `Core & all gateways (${escapeControl(rec.cache_generation.slice(0, 8))})`;
}

function allTargetReceiptBanner(
  flushReceipt: LookupFlushed,
  status: LookupProviderStatus,
  edges: readonly EdgeView[],
  edgesLoaded: boolean,
): { severity?: "warning"; title: string; body: string } {
  const gen = escapeControl(flushReceipt.cache_generation.slice(0, 16));
  const matchedAll = status.flush_history.find(
    (rec) => rec.scope === "all" && rec.cache_generation === flushReceipt.cache_generation,
  );
  const confirmedNow =
    flushReceipt.confirmed ||
    Boolean(matchedAll?.confirmed) ||
    (status.cache_generation === flushReceipt.cache_generation && status.flush_state === "confirmed");
  if (confirmedNow) {
    return {
      title: "Cache flush confirmed",
      body: `Generation ${gen} confirmed across Core and all gateways.`,
    };
  }
  const pendingNames = flushReceipt.pending_edges.map((eid) => edgeDisplayName(eid, edges, edgesLoaded));
  const waitingText = pendingNames.length > 0 ? `; waiting on ${pendingNames.join(", ")}` : "";
  if (matchedAll) {
    return {
      severity: "warning",
      title: "Cache flush pending confirmation",
      body: `Generation ${gen} is pending confirmation${waitingText}.`,
    };
  }
  return {
    severity: "warning",
    title: "Cache flush requested",
    body: `Generation ${gen} requested${waitingText}.`,
  };
}

function CacheFlushSection({
  providerName,
  status,
  edges,
  edgesLoaded,
  flushReceipt,
  flushError,
  flushing,
  onFlush,
}: Readonly<{
  providerName: string;
  status: LookupProviderStatus;
  edges: readonly EdgeView[];
  edgesLoaded: boolean;
  flushReceipt: LookupFlushed | null;
  flushError: string;
  flushing: boolean;
  onFlush: () => Promise<void>;
}>) {
  const flushTone = status.flush_state === "confirmed" ? "green" : "amber";
  const flushLabel = status.flush_state === "confirmed" ? "Confirmed" : "Pending confirmation";
  const receiptIndex = flushReceipt
    ? status.flush_history.findIndex(
        (rec) => rec.scope === "all" && rec.cache_generation === flushReceipt.cache_generation,
      )
    : -1;
  const showReceipt = flushReceipt !== null && receiptIndex <= 0;
  const receiptBanner = showReceipt ? allTargetReceiptBanner(flushReceipt, status, edges, edgesLoaded) : null;
  const latencyText = formatLatencyFact(status.latency_ms);
  const queueBreakdown = formatQueueBreakdown(status.queue_by_reason);

  const facts: FactRow[] = [
    { label: "Cached verdicts", value: fmt(status.verdicts) },
    { label: "Blocks retained", value: fmt(status.blocks) },
    {
      label: "Queued lookups",
      value: queueBreakdown ? `${fmt(status.queue)} (${queueBreakdown})` : fmt(status.queue),
    },
    ...(latencyText ? [{ label: "Core call latency", value: latencyText }] : []),
    { label: "Cache generation", value: escapeControl(status.cache_generation.slice(0, 16)) },
    { label: "Flush state", value: <State tone={flushTone}>{flushLabel}</State> },
  ];

  return (
    <Section title="Verdict cache & clearing">
      <FactList rows={facts} />
      <QuickActions>
        <Action
          label={flushing ? "Clearing…" : "Clear cache"}
          title={`Clear all cached verdicts for ${escapeControl(providerName)}?`}
          submit="Clear all caches"
          icon={<Eraser size={14} />}
          apply={onFlush}
        >
          <p>
            Clear cached verdicts for <strong>{escapeControl(providerName)}</strong> on <strong>Picket Core</strong>{" "}
            and advance the cache generation across all gateways running this provider.
          </p>
        </Action>
      </QuickActions>
      {flushError && (
        <Note
          severity="warning"
          title="Could not clear cache"
          action={
            <button type="button" className="text-link" disabled={flushing} onClick={() => void onFlush()}>
              Retry
            </button>
          }
        >
          <p>{flushError}</p>
        </Note>
      )}
      {receiptBanner && (
        <Note severity={receiptBanner.severity} title={receiptBanner.title}>
          <p>{receiptBanner.body}</p>
        </Note>
      )}
      {status.flush_history.length > 0 && (
        <div className="live-subcard">
          <strong>Recent cache flushes</strong>
          <FactList
            rows={status.flush_history.slice(0, 10).map((rec) => ({
              key: String(rec.id),
              label: formatFlushHistoryLabel(rec, edges, edgesLoaded),
              value: (
                <span>
                  {rec.confirmed ? (
                    <State tone="green">Confirmed {rec.confirmed_at ? relativeTime(rec.confirmed_at) : ""}</State>
                  ) : (
                    <State tone="amber">Pending · requested {relativeTime(rec.requested_at)}</State>
                  )}
                </span>
              ),
            }))}
          />
        </div>
      )}
    </Section>
  );
}

function lookupVerdictPresentation(lookup: LookupView): { label: string; tone: string } {
  switch (lookup.verdict) {
    case "block":
      return { label: "Block", tone: "red" };
    case "clean":
      return { label: "Clean", tone: "green" };
    case "unknown":
      return { label: "Unknown", tone: "gray" };
    case "timeout":
      return { label: "Timed out", tone: "amber" };
    case "error":
      return { label: "Error", tone: "amber" };
    case "rejected":
      return { label: "Rejected", tone: "amber" };
    case null:
    case "":
      return lookup.timed_out
        ? { label: "Timed out", tone: "amber" }
        : { label: "No verdict available", tone: "gray" };
    default:
      return { label: escapeControl(lookup.verdict), tone: "gray" };
  }
}

function decisionTone(decision: string): string {
  if (decision === "block") return "red";
  if (decision === "allow") return "green";
  if (decision === "rewrite") return "blue";
  return "amber";
}

function queryOutcomeDetail(
  log: LogRecord,
  providerId: string,
  providerNames: ReadonlyMap<string, string>,
): string | null {
  if (!asReason(log.reason)) return null;
  const words = reasonWords(log.decision, log.reason, log.profile);
  if (words.subject?.kind === "provider") {
    if (words.subject.id === providerId) return "decided by this provider";
    return `decided by ${escapeControl(providerNames.get(words.subject.id) ?? words.subject.id)}`;
  }
  if (words.subject?.kind === "bundle") {
    return `${words.short} (${escapeControl(words.subject.id)})`;
  }
  if (words.short === "No rule matched" || words.short === "Not reported") return null;
  return words.short;
}

function formatLookupMeta(lookup: LookupView): string[] {
  const meta: string[] = [];
  if (lookup.source === "cache") meta.push("cached");
  if (lookup.timed_out && lookup.verdict && lookup.verdict !== "timeout") meta.push("timed out");
  if (lookup.retry) meta.push("retry");
  if (typeof lookup.ms === "number" && Number.isFinite(lookup.ms)) meta.push(`${fmt(lookup.ms)} ms`);
  return meta;
}

function asyncOutcomePresentation(outcome: string): { label: string; tone: string } {
  switch (outcome) {
    case "block":
      return { label: "Block", tone: "red" };
    case "clean":
      return { label: "Clean", tone: "green" };
    case "pending":
      return { label: "Pending", tone: "blue" };
    case "unknown":
      return { label: "Unknown", tone: "gray" };
    case "timeout":
      return { label: "Timed out", tone: "amber" };
    case "error":
      return { label: "Error", tone: "amber" };
    case "rejected":
      return { label: "Rejected", tone: "amber" };
    case "skipped":
      return { label: "Skipped", tone: "gray" };
    default:
      return { label: escapeControl(outcome), tone: "gray" };
  }
}

function formatAsyncLookupMeta(entry: AsyncLookup): string[] {
  const meta: string[] = [];
  if (entry.shared) meta.push("shared");
  if (entry.prior_failures > 0) {
    meta.push(`${fmt(entry.prior_failures)} prior ${entry.prior_failures === 1 ? "failure" : "failures"}`);
  }
  if (typeof entry.start_us === "number" && typeof entry.end_us === "number" && entry.end_us >= entry.start_us) {
    meta.push(`${Math.round((entry.end_us - entry.start_us) / 1000)} ms`);
  }
  return meta;
}

function buildRecentVerdictRows(
  log: LogRecord,
  providerId: string,
  providerNames: ReadonlyMap<string, string>,
  flagged: ReadonlySet<string>,
): FactRow[] {
  const inlineEntries = (log.provider_lookups ?? []).filter((l) => l.provider === providerId);
  const bgEntries = (log.provider_async_lookups ?? []).filter((l) => l.provider === providerId);
  const rows: FactRow[] = [];

  if (inlineEntries.length === 0 && bgEntries.length === 0) {
    rows.push({
      key: "verdict-missing",
      label: "Provider verdict",
      value: <State tone="gray">No verdict available</State>,
    });
  }

  inlineEntries.forEach((lookup, idx) => {
    const suffix = inlineEntries.length > 1 ? ` #${idx + 1}` : "";
    const verdict = lookupVerdictPresentation(lookup);
    const meta = formatLookupMeta(lookup);
    rows.push({
      key: `verdict-${idx}`,
      label: `Provider verdict${suffix}`,
      value: (
        <span>
          <State tone={verdict.tone}>{verdict.label}</State>
          {meta.length > 0 ? ` · ${meta.join(" · ")}` : ""}
        </span>
      ),
    });
    if (typeof lookup.score === "number" && Number.isFinite(lookup.score)) {
      rows.push({
        key: `score-${idx}`,
        label: `Score${suffix}`,
        value: String(lookup.score),
      });
    }
    if (typeof lookup.reason === "string" && lookup.reason.trim()) {
      rows.push({
        key: `reason-${idx}`,
        label: `Reason${suffix}`,
        value: displayText(lookup.reason, flagged),
      });
    }
  });

  bgEntries.forEach((entry, idx) => {
    const suffix = bgEntries.length > 1 ? ` #${idx + 1}` : "";
    const pres = asyncOutcomePresentation(entry.outcome);
    const meta = formatAsyncLookupMeta(entry);
    rows.push({
      key: `bg-${idx}`,
      label: `Background lookup${suffix}`,
      value: (
        <span>
          <State tone={pres.tone}>{pres.label}</State>
          {meta.length > 0 ? ` · ${meta.join(" · ")}` : ""}
        </span>
      ),
    });
  });

  const outcomeLabel = names[log.decision] ?? escapeControl(log.decision);
  const outcomeDetail = queryOutcomeDetail(log, providerId, providerNames);
  rows.push(
    {
      key: "query-outcome",
      label: "Query outcome",
      value: (
        <span>
          <State tone={decisionTone(log.decision)}>{outcomeLabel}</State>
          {outcomeDetail ? ` · ${outcomeDetail}` : ""}
        </span>
      ),
    },
    {
      key: "time",
      label: "Time",
      value: relativeTime(log.ts),
    },
  );
  return rows;
}

function RecentVerdictsSection({
  providerId,
  providerNames,
  go,
}: Readonly<{
  providerId: string;
  providerNames: ReadonlyMap<string, string>;
  go: Go;
}>) {
  const logsQuery = useLookupProviderLogs(providerId, 10);
  const openAlerts = useOpenAlerts().data;
  const flagged = useMemo(() => flaggedDomainsOf(openAlerts), [openAlerts]);
  const logs: LogRecord[] = logsQuery.data?.items ?? [];

  return (
    <Section
      title="Recent provider activity"
      action={
        <span className="row">
          <a
            className="text-link"
            {...go.link("queries", undefined, undefined, undefined, undefined, {
              lookup_provider: providerId,
              lookup_timing: "inline",
            })}
          >
            Inline
          </a>
          <a
            className="text-link"
            {...go.link("queries", undefined, undefined, undefined, undefined, {
              lookup_provider: providerId,
              lookup_timing: "background",
            })}
          >
            Background
          </a>
          <a
            className="text-link"
            {...go.link("queries", undefined, undefined, undefined, undefined, { lookup_provider: providerId })}
          >
            View queries <ArrowUpRight size={14} />
          </a>
        </span>
      }
    >
      <p>
        <small>
          Shows recorded inline verdicts and background lookup traces. Queries without edge request tracing or past trace
          retention are not included in background results.
        </small>
      </p>
      {logsQuery.isPending && <p>Loading recent provider activity…</p>}
      {logsQuery.error && (
        <Note severity="warning" title="Could not load recent queries">
          <p>{errorMessage(logsQuery.error)}</p>
        </Note>
      )}
      {!logsQuery.isPending && !logsQuery.error && logs.length === 0 && (
        <p>No logged queries matched this lookup provider yet.</p>
      )}
      {logs.map((log) => (
        <div key={log.id} className="live-subcard">
          <LinkRow
            go={go}
            page="queries"
            id={log.id}
            label={displayText(log.qname, flagged)}
            meta={escapeControl(log.qtype)}
            icon={<Globe size={16} />}
          />
          <FactList rows={buildRecentVerdictRows(log, providerId, providerNames, flagged)} />
        </div>
      ))}
    </Section>
  );
}

type PreviewStatus = "idle" | "loading" | "ready" | "error";

function useDebouncedLookupPreview() {
  const { run: runLatest, cancel: cancelLatest } = useLatestAsync();
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastReqRef = useRef<{ moduleId: string; body: Record<string, unknown> } | null>(null);
  const [status, setStatus] = useState<PreviewStatus>("idle");
  const [view, setView] = useState<ResolvedView | null>(null);
  const [error, setError] = useState("");

  const clearTimer = useCallback(() => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const cancel = useCallback(
    (clearView = false) => {
      clearTimer();
      cancelLatest();
      lastReqRef.current = null;
      setStatus("idle");
      setError("");
      if (clearView) setView(null);
    },
    [cancelLatest, clearTimer],
  );

  useEffect(() => {
    return () => {
      clearTimer();
      cancelLatest();
    };
  }, [cancelLatest, clearTimer]);

  const schedule = useCallback(
    (moduleId: string, body: Record<string, unknown>, debounceMs = 0) => {
      clearTimer();
      lastReqRef.current = { moduleId, body };
      setStatus("loading");
      setError("");
      const fire = () => {
        void runLatest(
          (signal) => resolveLookupDraft(moduleId, body, signal),
          (resolvedView) => {
            setView(resolvedView);
            setStatus("ready");
            setError("");
          },
          (err) => {
            setStatus("error");
            setError(errorMessage(err));
          },
        );
      };
      if (debounceMs > 0) {
        timerRef.current = setTimeout(() => {
          timerRef.current = null;
          fire();
        }, debounceMs);
      } else {
        fire();
      }
    },
    [clearTimer, runLatest],
  );

  const retry = useCallback(() => {
    const req = lastReqRef.current;
    if (req) schedule(req.moduleId, req.body, 0);
  }, [schedule]);

  return useMemo(
    () => ({ status, view, error, schedule, retry, cancel }),
    [status, view, error, schedule, retry, cancel],
  );
}

function applyPresetToIntent(
  prev: LookupIntentDraft,
  nextPreset: LookupPresetRef | null,
): LookupIntentDraft {
  const switchingPresetId = (prev.preset?.id ?? "") !== (nextPreset?.id ?? "");
  let nextStored = prev.stored;
  let nextRulesDraft = prev.rulesDraft;
  if (switchingPresetId && nextPreset !== null) {
    // Switching to a preset clears stale rules overrides so preset rules take effect while keeping
    // the upstream group (config.servers) and unrelated edits intact.
    nextStored = deleteNested(nextStored, ["config", "rules"]);
    nextRulesDraft = undefined;
  }
  return { ...prev, preset: nextPreset, stored: nextStored, rulesDraft: nextRulesDraft };
}

function activeHeadersForErrorMap(
  draft: LookupIntentDraft,
  effective: Record<string, unknown>,
): HeaderDraft[] | undefined {
  if (draft.module !== "http_json") return undefined;
  if (draft.headersDraft !== undefined) return draft.headersDraft;
  const raw = asRecord(asRecord(draft.stored.config).headers ?? asRecord(effective.config).headers);
  return Object.entries(raw).map(([key, value], idx) => ({
    id: `stored-${idx}-${key}`,
    key,
    value: typeof value === "string" ? value : "",
  }));
}

function toChoiceState(query: {
  isPending: boolean;
  isError: boolean;
  error: unknown;
  refetch: () => Promise<unknown>;
}): LookupChoiceQueryState {
  return {
    isPending: query.isPending,
    isError: query.isError,
    error: query.isError ? errorMessage(query.error) : undefined,
    onRetry: () => {
      void query.refetch();
    },
  };
}

function LookupSettingsForm({
  provider,
  resolved,
  onReloadResolved,
  savedWarnings,
  onSavedWarnings,
  modules,
  modulesState,
  groups,
  groupsState,
  upstreams,
  proxies,
  proxiesState,
  edges,
  requireEdges,
  bundles,
  secrets,
  trustStores,
}: Readonly<{
  provider: LookupProviderDef;
  resolved: ResolvedView;
  onReloadResolved: () => void;
  savedWarnings: readonly string[];
  onSavedWarnings: (warnings: string[]) => void;
  modules: LookupModuleInfo[];
  modulesState?: LookupChoiceQueryState;
  groups: UpstreamGroupDef[];
  groupsState?: LookupChoiceQueryState;
  upstreams: UpstreamDef[];
  proxies: ProxyDef[];
  proxiesState?: LookupChoiceQueryState;
  edges: EdgeView[];
  requireEdges: boolean;
  bundles: BundleDef[];
  secrets: SecretView[];
  trustStores: TrustStoreDef[];
}>) {
  const { notify } = useLiveSession();
  const saveProvider = useSaveEntity("lookup-providers");
  const preview = useDebouncedLookupPreview();
  const initialDraft = useMemo(() => lookupIntentFromResolved(provider, resolved), [provider, resolved]);
  const [draftOverride, setDraftOverride] = useState<LookupIntentDraft | null>(null);
  /** What editing began from: the stored intent, and the body that saves the form unchanged. */
  const [editBase, setEditBase] = useState<{ stored: Record<string, unknown>; body: LookupProviderDef } | null>(null);
  const [staleEntity, setStaleEntity] = useState<StaleEntity<ResolvedView> | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const draft = draftOverride ?? initialDraft;
  const activeView = preview.view ?? resolved;
  const effective = asRecord(activeView.effective);
  const presetProblem = activeView.preset_problem ?? undefined;
  const dirty = draftOverride !== null;
  const dnsPresets = modules.find((m) => m.id === "dns")?.presets ?? [];
  const providerId = provider.id ?? "";

  function beginEditIfNeeded() {
    if (draftOverride === null) {
      setEditBase({ stored: comparableLookupStored(resolved.stored), body: buildLookupPayload(providerId, initialDraft) });
    }
    setStaleEntity(null);
    setFieldErrors({});
    setSaveError("");
  }

  function mutateDraft(updater: (cur: LookupIntentDraft) => LookupIntentDraft) {
    beginEditIfNeeded();
    setDraftOverride((prev) => updater(prev ?? initialDraft));
  }

  function handlePresetChange(nextPreset: LookupPresetRef | null, debounce = false) {
    beginEditIfNeeded();
    const next = applyPresetToIntent(draft, nextPreset);
    setDraftOverride(next);
    preview.schedule(next.module, buildLookupPayload(providerId, next), debounce ? 150 : 0);
  }

  function resetDraft() {
    preview.cancel(true);
    setDraftOverride(null);
    setEditBase(null);
    setStaleEntity(null);
    setFieldErrors({});
    setSaveError("");
  }

  async function handleSave(overwrite = false) {
    setSaveError("");
    setFieldErrors({});
    setStaleEntity(null);
    const validation = validateLookupDraft(draft, {
      effective,
      presets: dnsPresets,
      groups,
      upstreams,
      proxies,
      edges,
      requireEdges,
      groupsError: Boolean(groupsState?.isError),
      proxiesError: Boolean(proxiesState?.isError),
    });
    if (validation) {
      setFieldErrors(validation.fields);
      setSaveError(validation.message);
      throw new Error(validation.message);
    }
    const baseSnapshot = editBase?.stored ?? comparableLookupStored(resolved.stored);
    try {
      const body = buildLookupPayload(providerId, draft);
      const outcome = await saveProvider.mutateAsync({
        id: providerId,
        body,
        flags: draft.clearCachedOnSave ? { clear_cached_verdicts: true } : undefined,
        check: overwrite
          ? undefined
          : async () => {
              const fresh = await unwrap(
                client.GET("/api/ui/v1/lookup-providers/{id}/resolved", {
                  params: { path: { id: providerId } },
                }),
              );
              if (!sameJson(comparableLookupStored(fresh.stored), baseSnapshot)) {
                throw new StaleEntity(fresh);
              }
            },
        over: overwrite ? (current) => overIntent(editBase?.body, body, current, LOOKUP_PROVIDER_LAYERS) : undefined,
      });
      const warnings = outcomeWarningMessages(outcome);
      onSavedWarnings(warnings);
      resetDraft();
      notify(warnings.length > 0 ? "Lookup provider saved with warnings" : "Lookup provider saved");
    } catch (e) {
      const mapped = mapWriteError(e);
      if (mapped.staleEntity) {
        setStaleEntity(mapped.staleEntity as StaleEntity<ResolvedView>);
        return;
      }
      const nextFields = mapLookupWriteErrors(mapped, draft.module, activeHeadersForErrorMap(draft, effective));
      if (Object.keys(nextFields).length > 0) setFieldErrors(nextFields);
      setSaveError(mapped.message);
      throw new Error(mapped.message, { cause: e });
    }
  }

  return (
    <InlineEdit
      noValidate
      dirty={dirty}
      error={saveError}
      cancel={resetDraft}
      saving={saveProvider.isPending}
      apply={() => handleSave(false)}
      footerNote={
        staleEntity && (
          <EntityConflictBanner
            title="Lookup provider changed elsewhere"
            message={staleEntity.message}
            busy={saveProvider.isPending}
            onReload={() => {
              resetDraft();
              onReloadResolved();
            }}
            onOverwrite={() => void handleSave(true).catch((err: unknown) => setSaveError(errorMessage(err)))}
          />
        )
      }
    >
      <SavedWarningsNote warnings={savedWarnings} title="Saved with warnings" onDismiss={() => onSavedWarnings([])} />
      <div className="field">
        <label htmlFor="lookup-name">Name</label>
        <input
          id="lookup-name"
          aria-label="Name"
          aria-invalid={fieldErrors.name ? true : undefined}
          aria-describedby={fieldErrors.name ? "lookup-name-error" : undefined}
          required
          value={draft.name}
          onChange={(e) => mutateDraft((cur) => ({ ...cur, name: e.target.value }))}
        />
        {fieldErrors.name && (
          <span id="lookup-name-error" className="field-error" role="alert">
            {fieldErrors.name}
          </span>
        )}
      </div>
      <LookupFormFields
        draft={draft}
        effective={effective}
        isNew={false}
        defaultsReady={preview.status !== "loading" && preview.status !== "error"}
        defaultsLoading={preview.status === "loading"}
        defaultsError={preview.status === "error" ? preview.error : ""}
        onRetryDefaults={preview.retry}
        presetProblem={presetProblem}
        modules={modules}
        modulesState={modulesState}
        groups={groups}
        groupsState={groupsState}
        upstreams={upstreams}
        proxies={proxies}
        proxiesState={proxiesState}
        edges={edges}
        requireEdges={requireEdges}
        bundles={bundles}
        secrets={secrets}
        trustStores={trustStores}
        fieldErrors={fieldErrors}
        onModuleChange={() => {}}
        onPresetChange={handlePresetChange}
        onSetStored={(path, value) => mutateDraft((cur) => ({ ...cur, stored: setNested(cur.stored, path, value) }))}
        onResetStored={(path) => {
          beginEditIfNeeded();
          const next = resetIntentPath(draft, path);
          setDraftOverride(next);
          preview.schedule(next.module, buildLookupPayload(providerId, next));
        }}
        onPatchDraft={(patch) => mutateDraft((cur) => ({ ...cur, ...patch }))}
        onTrustStoreChange={(trustStore) => mutateDraft((cur) => ({ ...cur, trustStore }))}
        onClearCachedChange={(clearCachedOnSave) => mutateDraft((cur) => ({ ...cur, clearCachedOnSave }))}
      />
    </InlineEdit>
  );
}

function NewLookupProviderDialog({
  open,
  onOpenChange,
  modules,
  modulesState,
  groups,
  groupsState,
  upstreams,
  proxies,
  proxiesState,
  bundles,
  secrets,
  trustStores,
  onCreated,
}: Readonly<{
  open: boolean;
  onOpenChange: (open: boolean) => void;
  modules: LookupModuleInfo[];
  modulesState?: LookupChoiceQueryState;
  groups: UpstreamGroupDef[];
  groupsState?: LookupChoiceQueryState;
  upstreams: UpstreamDef[];
  proxies: ProxyDef[];
  proxiesState?: LookupChoiceQueryState;
  bundles: BundleDef[];
  secrets: SecretView[];
  trustStores: TrustStoreDef[];
  onCreated: (id: string) => void;
}>) {
  const { notify } = useLiveSession();
  const saveProvider = useSaveEntity("lookup-providers");
  const preview = useDebouncedLookupPreview();
  const [generatedId, setGeneratedId] = useState<string>(() => generateEntityId());
  const [draft, setDraft] = useState<LookupIntentDraft>(() => emptyLookupIntent("dns"));
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const effective = asRecord(preview.view?.effective);
  const presetProblem = preview.view?.preset_problem ?? undefined;
  const defaultsReady = preview.status === "ready";
  const dnsPresets = modules.find((m) => m.id === "dns")?.presets ?? [];

  const wasOpenRef = useRef(false);
  useEffect(() => {
    if (open && !wasOpenRef.current) {
      const starter = emptyLookupIntent("dns");
      preview.schedule(starter.module, buildLookupPayload(generatedId, { ...starter, name: "New lookup" }));
    }
    wasOpenRef.current = open;
  }, [open, preview, generatedId]);

  function resetForm() {
    preview.cancel(true);
    setGeneratedId(generateEntityId());
    setDraft(emptyLookupIntent("dns"));
    setFieldErrors({});
    setError("");
  }

  function clearErrors() {
    setFieldErrors({});
    setError("");
  }

  function scheduleForDraft(next: LookupIntentDraft, debounce = false) {
    preview.schedule(
      next.module,
      buildLookupPayload(generatedId, { ...next, name: next.name || "New lookup" }),
      debounce ? 150 : 0,
    );
  }

  function handlePresetChange(nextPreset: LookupPresetRef | null, debounce = false) {
    const next = applyPresetToIntent(draft, nextPreset);
    setDraft(next);
    clearErrors();
    scheduleForDraft(next, debounce);
  }

  async function handleSubmit(e: SyntheticEvent) {
    e.preventDefault();
    setError("");
    setFieldErrors({});
    if (preview.status === "loading") {
      setError("Wait for Core to finish loading default settings before creating this provider.");
      return;
    }
    if (preview.status === "error") {
      setError("Resolve default settings from Core before creating this provider.");
      return;
    }
    const validation = validateLookupDraft(draft, {
      effective,
      presets: dnsPresets,
      groups,
      upstreams,
      proxies,
      requireEdges: false,
      groupsError: Boolean(groupsState?.isError),
      proxiesError: Boolean(proxiesState?.isError),
    });
    if (validation) {
      setFieldErrors(validation.fields);
      setError(validation.message);
      return;
    }
    const createdId = generatedId;
    try {
      const outcome = await saveProvider.mutateAsync({ body: buildLookupPayload(createdId, draft) });
      const warnings = outcomeWarningMessages(outcome);
      if (warnings.length > 0) {
        pendingCreateWarnings.set(createdId, warnings);
      }
      notify(warnings.length > 0 ? "Lookup provider created with warnings" : "Lookup provider created");
      resetForm();
      onOpenChange(false);
      onCreated(createdId);
    } catch (err) {
      const mapped = mapWriteError(err);
      const nextFields = mapLookupWriteErrors(mapped, draft.module, activeHeadersForErrorMap(draft, effective));
      if (Object.keys(nextFields).length > 0) setFieldErrors(nextFields);
      setError(mapped.message);
    }
  }

  const active = useShellOverlay();
  return (
    <Dialog.Root
      open={open && active}
      onOpenChange={(next) => {
        if (!active) return;
        if (!next) resetForm();
        onOpenChange(next);
      }}
    >
      <Dialog.Portal keepMounted={open}>
        <Dialog.Backdrop className="scrim" />
        <Dialog.Popup className="popup editor" inert={!active || undefined} finalFocus={active ? undefined : false}>
          <div className="editor-head">
            <Dialog.Title>New lookup provider</Dialog.Title>
            <Dialog.Close className="icon" aria-label="Close dialog">
              <X />
            </Dialog.Close>
          </div>
          <form noValidate onSubmit={(e) => void handleSubmit(e)}>
            <SavingFields saving={saveProvider.isPending}>
              <div className="field">
                <label htmlFor="new-lookup-name">Name</label>
                <input
                  id="new-lookup-name"
                  aria-label="Name"
                  aria-invalid={fieldErrors.name ? true : undefined}
                  aria-describedby={fieldErrors.name ? "new-lookup-name-error" : undefined}
                  required
                  placeholder="e.g. Quad9 threat lookup"
                  value={draft.name}
                  onChange={(e) => {
                    clearErrors();
                    setDraft((prev) => ({ ...prev, name: e.target.value }));
                  }}
                />
                {fieldErrors.name && (
                  <span id="new-lookup-name-error" className="field-error" role="alert">
                    {fieldErrors.name}
                  </span>
                )}
              </div>
              <LookupFormFields
                draft={draft}
                effective={effective}
                isNew
                defaultsReady={defaultsReady}
                defaultsLoading={preview.status === "loading"}
                defaultsError={preview.status === "error" ? preview.error : ""}
                onRetryDefaults={preview.retry}
                presetProblem={presetProblem}
                modules={modules}
                modulesState={modulesState}
                groups={groups}
                groupsState={groupsState}
                upstreams={upstreams}
                proxies={proxies}
                proxiesState={proxiesState}
                bundles={bundles}
                secrets={secrets}
                trustStores={trustStores}
                fieldErrors={fieldErrors}
                onModuleChange={(mod) => {
                  preview.cancel(true);
                  clearErrors();
                  const next: LookupIntentDraft = { ...emptyLookupIntent(mod), name: draft.name };
                  setDraft(next);
                  scheduleForDraft(next);
                }}
                onPresetChange={handlePresetChange}
                onSetStored={(path, value) => {
                  clearErrors();
                  setDraft((prev) => ({ ...prev, stored: setNested(prev.stored, path, value) }));
                }}
                onResetStored={(path) => {
                  const next = resetIntentPath(draft, path);
                  clearErrors();
                  setDraft(next);
                  scheduleForDraft(next);
                }}
                onPatchDraft={(patch) => {
                  clearErrors();
                  setDraft((prev) => ({ ...prev, ...patch }));
                }}
                onTrustStoreChange={(trustStore) => {
                  clearErrors();
                  setDraft((prev) => ({ ...prev, trustStore }));
                }}
                onClearCachedChange={() => {}}
              />
            </SavingFields>
            {error && (
              <div role="alert">
                <Note severity="warning" title="Could not create lookup provider">
                  <p>{error}</p>
                </Note>
              </div>
            )}
            <div className="editor-footer">
              <Dialog.Close className="secondary action">Cancel</Dialog.Close>
              <button type="submit" className="primary action" disabled={saveProvider.isPending}>
                Create provider
              </button>
            </div>
          </form>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function joinMetaNodes(items: readonly { key: string; node: ReactNode }[]): ReactNode {
  if (items.length === 0) return null;
  return (
    <small>
      {" · "}
      {items.map((item, idx) => (
        <span key={item.key}>
          {idx > 0 ? " · " : ""}
          {item.node}
        </span>
      ))}
    </small>
  );
}

function collectProviderHealthMeta(summary: LookupProviderStatusSummary): { key: string; node: ReactNode }[] {
  const metaParts: { key: string; node: ReactNode }[] = [];
  if (summary.paused_until) {
    metaParts.push({ key: "paused", node: "Paused" });
  } else if (summary.retry_at && summary.state !== "active") {
    metaParts.push({ key: "retry", node: <>Retry {relativeTime(summary.retry_at)}</> });
  }
  if (summary.open_alert_count > 0) {
    metaParts.push({
      key: "alerts",
      node: `${fmt(summary.open_alert_count)} ${summary.open_alert_count === 1 ? "alert" : "alerts"}`,
    });
  }
  if (summary.flush_state === "pending") {
    metaParts.push({ key: "flush", node: "Flush pending" });
  }
  return metaParts;
}

function renderProviderHealthCell(
  summary: LookupProviderStatusSummary | undefined,
  statusPending: boolean,
): ReactNode {
  if (!summary) {
    return statusPending ? "Checking…" : <State tone="gray">Unknown</State>;
  }
  const metaParts = collectProviderHealthMeta(summary);

  if (summary.state !== "active") {
    return (
      <span>
        <State tone={lookupStateTone(summary.state)}>{lookupStateLabel(summary.state)}</State>
        {joinMetaNodes(metaParts)}
      </span>
    );
  }
  const gatewaysOffline =
    summary.offline_edges > 0 && summary.online_edges === 0 && (summary.sync_attached || !summary.core_active);
  if (gatewaysOffline) {
    return (
      <span>
        <State tone="amber">Gateways offline</State>
        {joinMetaNodes(metaParts)}
      </span>
    );
  }
  if (!summary.core_active && summary.online_edges === 0 && summary.offline_edges === 0) {
    return <State tone="gray">Reloading</State>;
  }
  if (summary.offline_edges > 0) {
    metaParts.unshift({ key: "offline", node: `${fmt(summary.offline_edges)} offline` });
  }
  return (
    <span>
      <State tone="green">Active</State>
      {joinMetaNodes(metaParts)}
    </span>
  );
}

function renderProviderSelfTestCell(
  summary: LookupProviderStatusSummary | undefined,
  statusPending: boolean,
): ReactNode {
  if (!summary) {
    return statusPending ? "…" : <State tone="gray">Unknown</State>;
  }
  const result = asString(asRecord(summary.last_self_test).result);
  if (!result) return "Not run";
  return <State tone={selfTestResultTone(result)}>{escapeControl(result)}</State>;
}

function renderProviderActivityCell(
  summary: LookupProviderStatusSummary | undefined,
  statusPending: boolean,
): string {
  if (!summary) return statusPending ? "…" : "—";
  const parts: string[] = [];
  const totalCalls = summary.calls + summary.edge_calls;
  if (totalCalls > 0) parts.push(`${fmt(totalCalls)} calls`);
  if (summary.queue > 0) parts.push(`${fmt(summary.queue)} queued`);
  if (typeof summary.latency_ms?.p50 === "number" && Number.isFinite(summary.latency_ms.p50)) {
    parts.push(`${summary.latency_ms.p50.toFixed(1)} ms`);
  }
  return parts.length > 0 ? parts.join(" · ") : "Idle";
}

function matchesLookupProviderSearch(p: LookupProviderDef, needle: string): boolean {
  if (!needle) return true;
  const fields = [p.name, p.id, p.module, p.category, ...lookupDnsRuleIds(p)];
  return fields.filter((v): v is string => typeof v === "string").some((v) => v.toLowerCase().includes(needle));
}

export function LiveLookupsPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  onSearchChange,
  go,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
  go: Go;
}>) {
  const providersQuery = useEntities("lookup-providers");
  const statusesQuery = useLookupProvidersStatus();
  const modulesQuery = useLookupModules();
  const groupsQuery = useEntities("upstream-groups");
  const upstreamsQuery = useEntities("upstreams");
  const proxiesQuery = useEntities("proxies");
  const bundlesQuery = useEntities("bundles");
  const secretsQuery = useSecrets();
  const trustStoresQuery = useEntities("trust-stores");
  const [creating, setCreating] = useState(false);

  const providers = providersQuery.data ?? [];
  const statusByProvider = useMemo(
    () => new Map((statusesQuery.data ?? []).map((s) => [s.provider, s])),
    [statusesQuery.data],
  );
  const needle = search.trim().toLowerCase();
  const visible = providers.filter((p) => matchesLookupProviderSearch(p, needle));

  return (
    <>
      <div className="log-tools">
        <ListSearch
          label={"Search " + lowerLabel(pages.lookups)}
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
        <button type="button" className="action primary" onClick={() => setCreating(true)}>
          <Plus size={14} /> New lookup provider
        </button>
      </div>
      {providersQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load lookup providers">
            <p>{errorMessage(providersQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void providersQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      {statusesQuery.error && !providersQuery.error && (
        <div className="log-gap">
          <Note
            severity="warning"
            title="Could not load lookup provider status"
            action={
              <button type="button" className="text-link" onClick={() => void statusesQuery.refetch()}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(statusesQuery.error)}</p>
          </Note>
        </div>
      )}
      <div className="grid-scroll">
        <table aria-label="Lookup providers" className="grid lookups">
          <thead>
            <tr>
              <th>Provider</th>
              <th>Health</th>
              <th className="col-secondary">Self-test</th>
              <th className="col-secondary">Activity</th>
              <th className="col-secondary">Module</th>
              <th className="col-secondary">Category</th>
              <th className="col-secondary">Preset</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((p) => {
              const id = p.id ?? "";
              const presetId = asString(asRecord(p.preset).id);
              const summary = statusByProvider.get(id);
              return (
                <tr
                  key={id}
                  aria-selected={selectedId === id || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(id);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(id)}>
                      <Radar size={16} />
                      <span>{escapeControl(p.name || id)}</span>
                    </a>
                  </td>
                  <td>{renderProviderHealthCell(summary, statusesQuery.isPending)}</td>
                  <td className="col-secondary">{renderProviderSelfTestCell(summary, statusesQuery.isPending)}</td>
                  <td className="col-secondary">{renderProviderActivityCell(summary, statusesQuery.isPending)}</td>
                  <td className="col-secondary">{escapeControl(p.module ?? "—")}</td>
                  <td className="col-secondary">{escapeControl(p.category ?? "—")}</td>
                  <td className="col-secondary">{presetId ? escapeControl(presetId) : "Custom"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {providersQuery.isPending && <p className="log-empty">Loading lookup providers…</p>}
        {!providersQuery.isPending && !providersQuery.error && visible.length === 0 && (
          <p className="log-empty">
            {providers.length > 0 ? "No matching lookup providers." : "No lookup providers configured."}
          </p>
        )}
      </div>
      <footer className="live-pager">
        <output>{liveListCount(visible.length, providers.length, "provider", "providers")}</output>
      </footer>
      <NewLookupProviderDialog
        open={creating}
        onOpenChange={setCreating}
        modules={modulesQuery.data ?? []}
        modulesState={toChoiceState(modulesQuery)}
        groups={groupsQuery.data ?? []}
        groupsState={toChoiceState(groupsQuery)}
        upstreams={upstreamsQuery.data ?? []}
        proxies={proxiesQuery.data ?? []}
        proxiesState={toChoiceState(proxiesQuery)}
        bundles={bundlesQuery.data ?? []}
        secrets={secretsQuery.data ?? []}
        trustStores={trustStoresQuery.data ?? []}
        onCreated={(id) => go("lookups", id)}
      />
    </>
  );
}

export function LiveLookupInspector({
  providerId,
  tab,
  setTab,
  go,
  dismiss,
}: Readonly<{
  providerId: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}>) {
  const { notify } = useLiveSession();
  const providersQuery = useEntities("lookup-providers");
  const statusQuery = useLookupProviderStatus(providerId);
  const resolvedQuery = useLookupProviderResolved(providerId);
  const refsQuery = useReferences("lookup_provider", providerId);
  const modulesQuery = useLookupModules();
  const groupsQuery = useEntities("upstream-groups");
  const upstreamsQuery = useEntities("upstreams");
  const proxiesQuery = useEntities("proxies");
  const profilesQuery = useEntities("profiles");
  const bundlesQuery = useEntities("bundles");
  const secretsQuery = useSecrets();
  const trustStoresQuery = useEntities("trust-stores");
  const edgesQuery = useEdges();
  const testMutation = useTestLookupProvider();
  const flushMutation = useFlushLookupProvider();
  const edgeFlushMutation = useFlushEdgeLookup();
  const deleteProvider = useDeleteEntity("lookup-providers");

  const [lastTest, setLastTest] = useState<SelfTestView | null>(null);
  const [testError, setTestError] = useState("");
  const [testReloading, setTestReloading] = useState(false);
  const [flushReceipt, setFlushReceipt] = useState<LookupFlushed | null>(null);
  const [flushError, setFlushError] = useState("");
  const [edgeFlushOps, setEdgeFlushOps] = useState<Record<string, EdgeFlushOp>>({});
  const [flushingEdges, setFlushingEdges] = useState<Set<string>>(() => new Set());
  const [savedWarnings, setSavedWarnings] = useState<string[]>(() => {
    const initial = pendingCreateWarnings.get(providerId) ?? [];
    pendingCreateWarnings.delete(providerId);
    return initial;
  });

  const provider = providersQuery.data?.find((p) => p.id === providerId);
  const providerNames = useMemo(
    () => new Map((providersQuery.data ?? []).map((p) => [p.id ?? "", p.name || p.id || ""])),
    [providersQuery.data],
  );
  const status = statusQuery.data;
  const edges = edgesQuery.data ?? [];
  const edgesLoaded = edgesQuery.isSuccess;
  const requireEdges = isLookupProviderSync(providerId, profilesQuery.data ?? []) && edges.length > 0;

  async function handleTestNow() {
    setTestError("");
    setTestReloading(false);
    try {
      const res = await testMutation.mutateAsync(providerId);
      setLastTest(res);
      notify(`Self-test finished: ${res.result}`);
    } catch (e) {
      setTestReloading(isResourceConflict(e));
      setTestError(mapWriteError(e).message);
    }
  }

  async function handleFlushAll() {
    setFlushError("");
    try {
      const res = await flushMutation.mutateAsync(providerId);
      setFlushReceipt(res);
      notify(res.confirmed ? "Cache cleared and confirmed" : "Cache flush requested");
    } catch (e) {
      setFlushError(errorMessage(e));
    }
  }

  async function handleEdgeFlush(edgeId: string) {
    setFlushingEdges((prev) => new Set(prev).add(edgeId));
    setEdgeFlushOps((prev) =>
      prev[edgeId]?.status === "error"
        ? Object.fromEntries(Object.entries(prev).filter(([k]) => k !== edgeId))
        : prev,
    );
    try {
      const res = await edgeFlushMutation.mutateAsync({ edgeId, providerId });
      setEdgeFlushOps((prev) => ({
        ...prev,
        [edgeId]: {
          status: "requested",
          requestId: res.request_id,
        },
      }));
      notify(`Cache flush requested on ${edgeDisplayName(edgeId, edges, edgesLoaded)}`);
    } catch (e) {
      setEdgeFlushOps((prev) => ({
        ...prev,
        [edgeId]: { status: "error", error: errorMessage(e) },
      }));
    } finally {
      setFlushingEdges((prev) => {
        const next = new Set(prev);
        next.delete(edgeId);
        return next;
      });
    }
  }

  function renderBody() {
    if (providersQuery.isPending) {
      return (
        <div className="tab-body">
          <p data-settings-loading="true">Loading lookup provider…</p>
        </div>
      );
    }
    if (providersQuery.isError && !provider) {
      return (
        <div className="tab-body">
          <InspectorErrorState
            title="Could not load lookup provider"
            error={providersQuery.error}
            onRetry={() => void providersQuery.refetch()}
          />
        </div>
      );
    }
    if (!provider) {
      return (
        <div className="tab-body">
          <Note severity="warning" title="Lookup provider not found">
            <p>Core has no lookup provider named {escapeControl(providerId)}.</p>
          </Note>
        </div>
      );
    }

    const overview = (
      <>
        <Identity icon={<Radar size={22} />} title={escapeControl(provider.name || providerId)}>
          <span>{escapeControl(provider.module ?? "—")}</span>
          {status && (
            <>
              {" · "}
              <State tone={lookupStateTone(status.state)}>{lookupStateLabel(status.state)}</State>
            </>
          )}
        </Identity>
        <SavedWarningsNote warnings={savedWarnings} title="Saved with warnings" onDismiss={() => setSavedWarnings([])} />
        {statusQuery.error && (
          <Note
            severity="warning"
            title="Could not load provider status"
            action={
              <button type="button" className="text-link" onClick={() => void statusQuery.refetch()}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(statusQuery.error)}</p>
          </Note>
        )}
        {status && (
          <>
            <LookupAlertBanner status={status} go={go} />
            <SelfTestSection
              providerId={providerId}
              status={status}
              lastResult={lastTest}
              testError={testError}
              testReloading={testReloading}
              testing={testMutation.isPending}
              onTest={() => void handleTestNow()}
            />
            <CacheFlushSection
              providerName={provider.name || providerId}
              status={status}
              edges={edges}
              edgesLoaded={edgesLoaded}
              flushReceipt={flushReceipt}
              flushError={flushError}
              flushing={flushMutation.isPending}
              onFlush={handleFlushAll}
            />
            <LookupInstancesSection
              providerId={providerId}
              providerName={provider.name || providerId}
              instances={status.instances}
              edges={edges}
              edgesLoaded={edgesLoaded}
              flushHistory={status.flush_history}
              edgeFlushOps={edgeFlushOps}
              flushingEdges={flushingEdges}
              onEdgeFlush={handleEdgeFlush}
            />
          </>
        )}
        <RecentVerdictsSection providerId={providerId} providerNames={providerNames} go={go} />
        <LiveReferences
          kind="lookup_provider"
          id={providerId}
          go={go}
          emptyUsedBy="Not attached to any saved profile."
        />
        <LiveDeleteSection
          noun="lookup provider"
          name={provider.name || providerId}
          references={refsQuery.data}
          referencesPending={refsQuery.isPending}
          referencesError={refsQuery.isError}
          onRetryReferences={() => {
            void refsQuery.refetch();
          }}
          onDelete={async () => {
            await deleteProvider.mutateAsync(providerId);
            go("lookups");
            notify("Lookup provider deleted");
          }}
        />
      </>
    );

    let settings: ReactNode;
    if (resolvedQuery.data) {
      settings = (
        <LookupSettingsForm
          provider={provider}
          resolved={resolvedQuery.data}
          onReloadResolved={() => {
            void resolvedQuery.refetch();
            void providersQuery.refetch();
          }}
          savedWarnings={savedWarnings}
          onSavedWarnings={setSavedWarnings}
          modules={modulesQuery.data ?? []}
          modulesState={toChoiceState(modulesQuery)}
          groups={groupsQuery.data ?? []}
          groupsState={toChoiceState(groupsQuery)}
          upstreams={upstreamsQuery.data ?? []}
          proxies={proxiesQuery.data ?? []}
          proxiesState={toChoiceState(proxiesQuery)}
          edges={edges}
          requireEdges={requireEdges}
          bundles={bundlesQuery.data ?? []}
          secrets={secretsQuery.data ?? []}
          trustStores={trustStoresQuery.data ?? []}
        />
      );
    } else if (resolvedQuery.error) {
      settings = (
        <InspectorErrorState
          title="Could not load provider settings"
          error={resolvedQuery.error}
          onRetry={() => void resolvedQuery.refetch()}
        />
      );
    } else {
      settings = <p data-settings-loading="true">Loading provider settings…</p>;
    }

    return (
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          { label: "Overview", content: overview },
          { label: "Settings", content: settings },
        ]}
      />
    );
  }

  return (
    <>
      <div className="panel-head">
        <strong>{escapeControl(provider?.name || providerId)}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">{renderBody()}</div>
    </>
  );
}
