import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Eraser, FlaskConical, Plus, Radar } from "lucide-react";
import { StaleEntity, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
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
import { generateEntityId } from "@/lib/ids";
import { hasOwnLookupForm, moduleLabel } from "@/lib/plugins";
import { WaitsForPlugin } from "../../console/plugins";
import { CATEGORY, label, SELF_TEST_RESULT } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  Action,
  ActionHint,
  FactList,
  HeaderLink,
  Identity,
  InlineEdit,
  Note,
  Panels,
  QuickActions,
  Section,
  State,
  UnavailableAction,
  type FactRow,
} from "../../console/primitives";
import { fmt, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import type { TimeSpan } from "../../console/time-span";
import { InspectorShell, useRenameEntity } from "./inspector-shell";
import { RecentQueriesLoading } from "./chart-loading";
import { CheckedQueriesSection, LookupHealthSection } from "./lookup-activity";
import { CreatePanel } from "./create-panel";
import { QueryRows } from "./edge-telemetry";
import {
  CopyPanel,
  copyNameProblem,
  copySource,
  DuplicateSection,
  missingSecretProblem,
  MissingSecretsNote,
  providerCopy,
  useCopySeed,
  type ProviderCopy,
} from "./duplicate";
import { presetTitleIn } from "./entity-name";
import { Field } from "./field";
import { ListPage, ListRow } from "./list-page";
import { filteredRows } from "./row-filters";
import { sortedList, stateValue, type ListRoute } from "./sorting";
import { Loading, LoadingCards, loadingPanels } from "./loading";
import { isLookupProviderSync } from "./dns-groups";
import {
  asRecord,
  asString,
  generateRuleUuidHex,
  lookupStateLabel,
  lookupStateTone,
  omitKey,
  parsePresetRef,
  useLatestAsync,
  type PresetRef,
} from "./helpers";
import {
  LookupFormFields,
  buildLookupPayload,
  deleteNested,
  emptyLookupIntent,
  getNested,
  lookupIntentFromResolved,
  mapLookupWriteErrors,
  resetIntentPath,
  setNested,
  validateLookupDraft,
  withKnownEdits,
  withUntouchedSwitches,
  type HeaderDraft,
  type LookupChoiceQueryState,
  type LookupIntentDraft,
} from "./lookup-editor";
import { useCreateRoute } from "./create-route";
import { useLiveSession } from "./provider";
import { PageReadNote, ReadErrorNote } from "./read-note";
import {
  EntityConflictBanner,
  InspectorErrorState,
  LiveDeleteSection,
  LiveReferences,
  useEntityConflictReload,
  type ReloadEntity,
} from "./references";
import { isResourceConflict, mapWriteError } from "./write-feedback";

const moduleOf = (modules: readonly LookupModuleInfo[] | undefined, id: string | undefined) => modules?.find((m) => m.id === id);

/** What the settings of the provider's module are without its own. */
const inheritedConfig = (view: ResolvedView | null) => asRecord(asRecord(view?.inherited).config);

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
          <HeaderLink link={go.link("alerts", String(primaryId))} label="Open alert" />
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
            hint="Forget this provider’s stored verdicts on this gateway only."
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
    { label: "Last result", value: <State tone={selfTestResultTone(result)}>{escapeControl(label(SELF_TEST_RESULT, result))}</State> },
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

/** Why there is no self-test to run. The self-test of a plugin comes from its settings. */
const NO_SELF_TEST = "Set a test domain in Settings first.";
const NO_PLUGIN_SELF_TEST = "The plugin names no test domain for these settings.";

function SelfTestSection({
  providerName,
  isPlugin,
  status,
  lastResult,
  testError,
  testReloading,
  testing,
  onTest,
}: Readonly<{
  providerName: string;
  isPlugin: boolean;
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
        <p>
          {isPlugin
            ? NO_PLUGIN_SELF_TEST
            : `No self-test configured for ${escapeControl(providerName)}. Set a test domain in Settings to use one.`}
        </p>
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
  status,
  edges,
  edgesLoaded,
  flushReceipt,
  flushError,
  flushing,
  onFlush,
}: Readonly<{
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

/** What the provider said about a query: before the answer, after it, or both. */
function ProviderVerdicts({ record, providerId }: Readonly<{ record: LogRecord; providerId: string }>) {
  const verdicts = [
    ...(record.provider_lookups ?? [])
      .filter((l) => l.provider === providerId)
      .map((l) => ({ ...lookupVerdictPresentation(l), meta: formatLookupMeta(l) })),
    ...(record.provider_async_lookups ?? [])
      .filter((l) => l.provider === providerId)
      .map((l) => ({ ...asyncOutcomePresentation(l.outcome), meta: ["after answering", ...formatAsyncLookupMeta(l)] })),
  ];
  if (verdicts.length === 0) return "No verdict available";
  return verdicts.map(({ label: word, tone, meta }, i) => (
    <Fragment key={[word, ...meta].join(" ")}>
      {i > 0 && " · "}
      <State tone={tone}>{word}</State>
      {meta.length > 0 && ` · ${meta.join(" · ")}`}
    </Fragment>
  ));
}

const verdictsOf = (providerId: string) => (record: LogRecord) => (
  <ProviderVerdicts record={record} providerId={providerId} />
);

function RecentLookupsSection({ providerId, go }: Readonly<{ providerId: string; go: Go }>) {
  const logsQuery = useLookupProviderLogs(providerId, 5);
  const logs = logsQuery.data?.items ?? [];

  return (
    <Section title="Recent queries">
      {logsQuery.isPending && <RecentQueriesLoading />}
      {logsQuery.error && (
        <ReadErrorNote
          title="Could not load recent queries"
          error={logsQuery.error}
          inCard={logs.length === 0}
          onRetry={() => void logsQuery.refetch()}
        />
      )}
      {logsQuery.isSuccess && logs.length === 0 && <p>No logged query used this provider yet.</p>}
      <QueryRows records={logs} go={go} detail={verdictsOf(providerId)} />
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
  nextPreset: PresetRef | null,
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
  bundlesState,
  secrets,
  trustStores,
  pluginLink,
  copy,
  duplicateProblem,
  onDuplicate,
}: Readonly<{
  provider: LookupProviderDef;
  resolved: ResolvedView;
  onReloadResolved?: ReloadEntity;
  modules: LookupModuleInfo[];
  modulesState?: LookupChoiceQueryState;
  groups: UpstreamGroupDef[];
  groupsState?: LookupChoiceQueryState;
  upstreams: UpstreamDef[];
  proxies: ProxyDef[];
  proxiesState?: LookupChoiceQueryState;
  edges: EdgeView[];
  requireEdges: boolean;
  bundles: readonly BundleDef[] | undefined;
  bundlesState: LookupChoiceQueryState;
  secrets: SecretView[];
  trustStores: readonly TrustStoreDef[] | undefined;
  pluginLink: LinkProps;
  /** The provider is a copy that isn't saved yet. */
  copy?: { providers: readonly LookupProviderDef[]; missing: string[][]; onCreated: (id: string) => void; cancel: () => void };
  duplicateProblem?: string;
  onDuplicate?: () => void;
}>) {
  const { notify } = useLiveSession();
  const saveProvider = useSaveEntity("lookup-providers");
  const preview = useDebouncedLookupPreview();
  const initialDraft = useMemo(() => lookupIntentFromResolved(provider, resolved), [provider, resolved]);
  const [draftOverride, setDraftOverride] = useState<LookupIntentDraft | null>(null);
  /** What editing began from: the stored intent, the body that saves the form unchanged, the settings in use and what they inherit. */
  const [editBase, setEditBase] = useState<{
    stored: Record<string, unknown>;
    body: LookupProviderDef;
    config: Record<string, unknown>;
    inherited: Record<string, unknown>;
  } | null>(null);
  const [staleEntity, setStaleEntity] = useState<StaleEntity<ResolvedView> | null>(null);
  const conflictReload = useEntityConflictReload(onReloadResolved, () => resetDraft(), staleEntity);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const draft = draftOverride ?? initialDraft;
  const activeView = preview.view ?? resolved;
  const effective = asRecord(activeView.effective);
  const config = asRecord(asRecord(resolved.effective).config);
  const presetProblem = activeView.preset_problem ?? undefined;
  const dirty = draftOverride !== null;
  const dnsPresets = modules.find((m) => m.id === "dns")?.presets ?? [];
  const providerId = provider.id ?? "";

  function beginEditIfNeeded() {
    if (draftOverride === null) {
      setEditBase({
        stored: comparableLookupStored(resolved.stored),
        body: buildLookupPayload(providerId, initialDraft),
        config,
        inherited: inheritedConfig(resolved),
      });
    }
    setStaleEntity(null);
    setFieldErrors({});
    setSaveError("");
  }

  function mutateDraft(updater: (cur: LookupIntentDraft) => LookupIntentDraft) {
    beginEditIfNeeded();
    setDraftOverride((prev) => updater(prev ?? initialDraft));
  }

  function handlePresetChange(nextPreset: PresetRef | null, debounce = false) {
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

  function refuse(fields: Record<string, string>, message: string): never {
    setFieldErrors(fields);
    setSaveError(message);
    throw new Error(message);
  }

  async function handleSave(overwrite = false) {
    setSaveError("");
    setFieldErrors({});
    setStaleEntity(null);
    const schema = moduleOf(modules, draft.module)?.config_schema;
    const edited = withKnownEdits(draft, schema);
    const validation = validateLookupDraft(edited, {
      effective,
      presets: dnsPresets,
      groups,
      upstreams,
      proxies,
      edges,
      requireEdges,
      groupsError: Boolean(groupsState?.isError),
      proxiesError: Boolean(proxiesState?.isError),
      schema,
      isNew: copy !== undefined,
    });
    if (validation) refuse(validation.fields, validation.message);
    if (copy) {
      const nameProblem = copyNameProblem("lookup provider", edited.name, copy.providers);
      if (nameProblem) refuse({ name: nameProblem }, nameProblem);
      const secretProblem = missingSecretProblem(buildLookupPayload(providerId, edited), copy.missing);
      if (secretProblem) refuse({}, secretProblem);
    }
    const baseSnapshot = editBase?.stored ?? comparableLookupStored(resolved.stored);
    try {
      const body = buildLookupPayload(providerId, edited);
      if (copy) {
        await saveProvider.mutateAsync({ body });
        notify("Lookup provider duplicated");
        copy.onCreated(providerId);
        return;
      }
      await saveProvider.mutateAsync({
        id: providerId,
        body,
        flags: draft.clearCachedOnSave ? { clear_cached_verdicts: true } : undefined,
        compose: overwrite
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
              return { body, revision: fresh.revision };
            },
        over: overwrite ? (current) => overIntent(editBase?.body, body, current, LOOKUP_PROVIDER_LAYERS) : undefined,
      });
      resetDraft();
      notify("Lookup provider saved");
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
      dirty={dirty || copy !== undefined}
      unsaved={dirty}
      submit={copy && "Create provider"}
      error={saveError}
      cancel={copy ? copy.cancel : resetDraft}
      saving={saveProvider.isPending || conflictReload.reloading}
      apply={() => handleSave(false)}
      footerNote={
        staleEntity && (
          <EntityConflictBanner
            title="Lookup provider changed elsewhere"
            message={staleEntity.message}
            busy={saveProvider.isPending}
            reloading={conflictReload.reloading}
            reloadError={conflictReload.reloadError}
            onReload={conflictReload.reload}
            onOverwrite={() => void handleSave(true).catch((err: unknown) => setSaveError(errorMessage(err)))}
          />
        )
      }
    >
      {copy && <MissingSecretsNote missing={copy.missing} />}
      <LookupFormFields
        draft={draft}
        saved={copy ? undefined : initialDraft}
        nameField={
          <Field label="Name" error={fieldErrors.name}>
            <input
              aria-label="Name"
              required
              value={draft.name}
              onChange={(e) => mutateDraft((cur) => ({ ...cur, name: e.target.value }))}
            />
          </Field>
        }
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
        bundlesState={bundlesState}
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
        onClearCachedChange={copy ? undefined : (clearCachedOnSave) => mutateDraft((cur) => ({ ...cur, clearCachedOnSave }))}
        config={editBase?.config ?? config}
        inherited={editBase?.inherited ?? inheritedConfig(resolved)}
        pluginLink={pluginLink}
      />
      {onDuplicate && <DuplicateSection noun="lookup provider" dirty={dirty} problem={duplicateProblem} onDuplicate={onDuplicate} />}
    </InlineEdit>
  );
}

function NewLookupProviderDialog({
  open,
  onClose,
  modules,
  modulesState,
  groups,
  groupsState,
  upstreams,
  proxies,
  proxiesState,
  bundles,
  bundlesState,
  secrets,
  trustStores,
  onCreated,
}: Readonly<{
  open: boolean;
  onClose: () => void;
  modules: LookupModuleInfo[];
  modulesState?: LookupChoiceQueryState;
  groups: UpstreamGroupDef[];
  groupsState?: LookupChoiceQueryState;
  upstreams: UpstreamDef[];
  proxies: ProxyDef[];
  proxiesState?: LookupChoiceQueryState;
  bundles: readonly BundleDef[] | undefined;
  bundlesState: LookupChoiceQueryState;
  secrets: SecretView[];
  trustStores: readonly TrustStoreDef[] | undefined;
  onCreated: (id: string) => void;
}>) {
  const { notify } = useLiveSession();
  const saveProvider = useSaveEntity("lookup-providers");
  const preview = useDebouncedLookupPreview();
  const [generatedId, setGeneratedId] = useState<string>(() => generateEntityId());
  const [initial, setInitial] = useState<LookupIntentDraft>(() => emptyLookupIntent("dns"));
  const [draft, setDraft] = useState(initial);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const effective = asRecord(preview.view?.effective);
  const presetProblem = preview.view?.preset_problem ?? undefined;
  const defaultsReady = preview.status === "ready";
  const dnsPresets = modules.find((m) => m.id === "dns")?.presets ?? [];

  function resetForm() {
    const starter = emptyLookupIntent("dns");
    const id = generateEntityId();
    setGeneratedId(id);
    setDraft(starter);
    setInitial(starter);
    setFieldErrors({});
    setError("");
    preview.cancel(true);
    preview.schedule(starter.module, buildLookupPayload(id, { ...starter, name: "New lookup" }));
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

  function handlePresetChange(nextPreset: PresetRef | null, debounce = false) {
    const next = applyPresetToIntent(draft, nextPreset);
    setDraft(next);
    clearErrors();
    scheduleForDraft(next, debounce);
  }

  async function create() {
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
    const schema = moduleOf(modules, draft.module)?.config_schema;
    const edited = withKnownEdits(draft, schema);
    const validation = validateLookupDraft(edited, {
      effective,
      presets: dnsPresets,
      groups,
      upstreams,
      proxies,
      requireEdges: false,
      groupsError: Boolean(groupsState?.isError),
      proxiesError: Boolean(proxiesState?.isError),
      schema,
      isNew: true,
    });
    if (validation) {
      setFieldErrors(validation.fields);
      setError(validation.message);
      return;
    }
    const createdId = generatedId;
    try {
      await saveProvider.mutateAsync({ body: buildLookupPayload(createdId, withUntouchedSwitches(edited, schema, inheritedConfig(preview.view))) });
      notify("Lookup provider created");
      onCreated(createdId);
      onClose();
    } catch (err) {
      const mapped = mapWriteError(err);
      const nextFields = mapLookupWriteErrors(mapped, draft.module, activeHeadersForErrorMap(draft, effective));
      if (Object.keys(nextFields).length > 0) setFieldErrors(nextFields);
      setError(mapped.message);
    }
  }

  return (
    <CreatePanel
      open={open}
      title="New lookup provider"
      onOpen={resetForm}
      onClose={onClose}
    >
      {(close) => (
        <InlineEdit
          noValidate
          dirty
          unsaved={!sameJson(draft, initial)}
          errorTitle="Could not create lookup provider"
          submit="Create provider"
          saving={saveProvider.isPending}
          error={error}
          cancel={close}
          apply={create}
        >
          <Section title="Lookup provider settings">
            <Field label="Name" error={fieldErrors.name}>
              <input
                aria-label="Name"
                required
                placeholder="e.g. Quad9 threat lookup"
                value={draft.name}
                onChange={(e) => {
                  clearErrors();
                  setDraft((prev) => ({ ...prev, name: e.target.value }));
                }}
              />
            </Field>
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
              bundlesState={bundlesState}
              secrets={secrets}
              trustStores={trustStores}
              fieldErrors={fieldErrors}
              onModuleChange={(mod) => {
                preview.cancel(true);
                clearErrors();
                const next: LookupIntentDraft = {
                  ...emptyLookupIntent(mod),
                  name: draft.name,
                };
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
              inherited={inheritedConfig(preview.view)}
            />
          </Section>
        </InlineEdit>
      )}
    </CreatePanel>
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

const waitingBadge = (off: boolean) =>
  off ? { tone: undefined, label: "Plugin switched off" } : { tone: "amber", label: "Waiting for plugin" };

const WaitingState = ({ off }: Readonly<{ off: boolean }>) => {
  const { tone, label } = waitingBadge(off);
  return <State tone={tone}>{label}</State>;
};

function providerHealthBadge(
  summary: LookupProviderStatusSummary | undefined,
  module: LookupModuleInfo | undefined,
): { tone?: string; label: string } {
  if (module?.waiting) return waitingBadge(module.off);
  if (!summary) return { tone: "gray", label: "Unknown" };
  const { state, core_active, online_edges, offline_edges, sync_attached } = summary;
  if (state !== "active") return { tone: lookupStateTone(state), label: lookupStateLabel(state) };
  if (offline_edges > 0 && online_edges === 0 && (sync_attached || !core_active)) return { tone: "amber", label: "Gateways offline" };
  if (!core_active && online_edges === 0 && offline_edges === 0) return { tone: "gray", label: "Reloading" };
  return { tone: "green", label: "Active" };
}

function renderProviderHealthCell(
  summary: LookupProviderStatusSummary | undefined,
  statusPending: boolean,
  module: LookupModuleInfo | undefined,
): ReactNode {
  if (!summary && statusPending && !module?.waiting) return <Loading layout="text">Checking…</Loading>;
  const { tone, label } = providerHealthBadge(summary, module);
  const state = <State tone={tone}>{label}</State>;
  if (!summary || module?.waiting || label === "Reloading") return state;
  const metaParts = collectProviderHealthMeta(summary);
  if (label === "Active" && summary.offline_edges > 0) {
    metaParts.unshift({ key: "offline", node: `${fmt(summary.offline_edges)} offline` });
  }
  return (
    <span>
      {state}
      {joinMetaNodes(metaParts)}
    </span>
  );
}

function renderProviderSelfTestCell(
  summary: LookupProviderStatusSummary | undefined,
  statusPending: boolean,
): ReactNode {
  if (!summary) {
    return statusPending ? <Loading layout="text">Loading self-test status…</Loading> : <State tone="gray">Unknown</State>;
  }
  const result = asString(asRecord(summary.last_self_test).result);
  if (!result) return "Not run";
  return <State tone={selfTestResultTone(result)}>{escapeControl(label(SELF_TEST_RESULT, result))}</State>;
}

function renderProviderActivityCell(
  summary: LookupProviderStatusSummary | undefined,
  statusPending: boolean,
): ReactNode {
  if (!summary) return statusPending ? <Loading layout="text">Loading provider activity…</Loading> : "—";
  const parts: string[] = [];
  const totalCalls = summary.calls + summary.edge_calls;
  if (totalCalls > 0) parts.push(`${fmt(totalCalls)} calls`);
  if (summary.queue > 0) parts.push(`${fmt(summary.queue)} queued`);
  if (typeof summary.latency_ms?.p50 === "number" && Number.isFinite(summary.latency_ms.p50)) {
    parts.push(`${summary.latency_ms.p50.toFixed(1)} ms`);
  }
  return parts.length > 0 ? parts.join(" · ") : "Idle";
}

export function LiveLookupsPage({
  selectedId,
  rowLink,
  go,
  ...route
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  go: Go;
} & ListRoute>) {
  const providersQuery = useEntities("lookup-providers");
  const statusesQuery = useLookupProvidersStatus();
  const modulesQuery = useLookupModules();
  const groupsQuery = useEntities("upstream-groups");
  const upstreamsQuery = useEntities("upstreams");
  const proxiesQuery = useEntities("proxies");
  const bundlesQuery = useEntities("bundles");
  const secretsQuery = useSecrets();
  const trustStoresQuery = useEntities("trust-stores");
  const create = useCreateRoute();

  const providers = providersQuery.data ?? [];
  const statusByProvider = useMemo(
    () => new Map((statusesQuery.data ?? []).map((s) => [s.provider, s])),
    [statusesQuery.data],
  );

  const presets = (modulesQuery.data ?? []).flatMap((m) => m.presets);
  const presetOf = (p: LookupProviderDef) => {
    const preset = parsePresetRef(p.preset);
    return preset ? presetTitleIn(presets, preset.id) : "Custom";
  };
  const statusOf = (p: LookupProviderDef) => statusByProvider.get(p.id ?? "");
  const healthOf = (p: LookupProviderDef) => providerHealthBadge(statusOf(p), moduleOf(modulesQuery.data, p.module));
  const shown = filteredRows(providersQuery, providers, ["provider", "providers"], [
    { kind: "status", param: "state", of: (p) => ({ label: healthOf(p).label }), needs: [{ query: statusesQuery, noun: "lookup provider status" }, { query: modulesQuery, noun: "lookup modules" }] },
    { kind: "category", param: "category", of: ({ category }) => (category ? { value: category, label: label(CATEGORY, category) } : []) },
  ], route);
  const list = sortedList(
    shown.rows,
    [
      { column: "name", name: "Provider", value: (p) => p.name || p.id },
      {
        column: "health",
        name: "Health",
        value: (p) => stateValue(healthOf(p)),
      },
      {
        column: "selftest",
        name: "Self-test",
        className: "col-secondary",
        value: (p) => {
          const result = asString(asRecord(statusOf(p)?.last_self_test).result);
          return result ? stateValue({ tone: selfTestResultTone(result), label: label(SELF_TEST_RESULT, result) }) : null;
        },
      },
      {
        column: "activity",
        name: "Activity",
        className: "col-secondary",
        value: (p) => {
          const st = statusOf(p);
          return st && st.calls + st.edge_calls;
        },
        desc: true,
      },
      {
        column: "module",
        name: "Module",
        className: "col-secondary",
        value: (p) => {
          const module = moduleOf(modulesQuery.data, p.module);
          return moduleLabel(p.module ?? "—", module?.plugin, module?.name);
        },
      },
      { column: "category", name: "Category", className: "col-secondary", value: (p) => p.category && label(CATEGORY, p.category) },
      { column: "preset", name: "Preset", className: "col-secondary", value: presetOf },
    ],
    route,
  );

  return (
    <>
      <ListPage
        label="Lookup providers"
        className="lookups"
        actions={
          <a className="action secondary" {...create.link}>
            <Plus size={14} /> New lookup provider
          </a>
        }
        notes={
          <>
            <PageReadNote query={providersQuery} severity="critical" title="Could not load lookup providers" />
            {!providersQuery.error && (
              <PageReadNote query={statusesQuery} title="Could not load lookup provider status" />
            )}
            {!providersQuery.error && route.filters?.state && <PageReadNote query={modulesQuery} title="Could not load lookup modules" />}
          </>
        }
        tools={shown.tools}
        columns={list.columns}
        query={shown.query}
        loading="Loading lookup providers…"
        empty={list.rows.length === 0 && (providers.length === 0 ? "No lookup providers configured." : shown.noMatch)}
        count={shown.count}
      >
        {list.rows.map((p) => {
          const id = p.id ?? "";
          const summary = statusByProvider.get(id);
          const module = moduleOf(modulesQuery.data, p.module);
          return (
            <ListRow
              key={id}
              selected={selectedId === id}
              link={rowLink(id)}
              icon={Radar}
              name={escapeControl(p.name || id)}
            >
              <td>{renderProviderHealthCell(summary, statusesQuery.isPending, module)}</td>
              <td className="col-secondary">{renderProviderSelfTestCell(summary, statusesQuery.isPending)}</td>
              <td className="col-secondary">{renderProviderActivityCell(summary, statusesQuery.isPending)}</td>
              <td className="col-secondary">{escapeControl(moduleLabel(p.module ?? "—", module?.plugin, module?.name))}</td>
              <td className="col-secondary">{p.category ? label(CATEGORY, p.category) : "—"}</td>
              <td className="col-secondary">{escapeControl(presetOf(p))}</td>
            </ListRow>
          );
        })}
      </ListPage>
      <NewLookupProviderDialog
        open={create.open}
        onClose={create.close}
        modules={modulesQuery.data ?? []}
        modulesState={toChoiceState(modulesQuery)}
        groups={groupsQuery.data ?? []}
        groupsState={toChoiceState(groupsQuery)}
        upstreams={upstreamsQuery.data ?? []}
        proxies={proxiesQuery.data ?? []}
        proxiesState={toChoiceState(proxiesQuery)}
        bundles={bundlesQuery.data}
        bundlesState={toChoiceState(bundlesQuery)}
        secrets={secretsQuery.data ?? []}
        trustStores={trustStoresQuery.data}
        onCreated={(id) => go("lookups", id)}
      />
    </>
  );
}

function loadingModuleCards(provider: LookupProviderDef): [string, number][] {
  if (!hasOwnLookupForm(provider.module)) return [["Plugin settings", 3]];
  if (provider.module === "http_json") return [["HTTP JSON request", 6]];
  // The rules are folded.
  return [["DNS lookup configuration", 3], ["Verdict rules", 0]];
}

/** The provider's name, module and state, and what it waits for. */
function LookupIdentity({
  provider,
  module,
  pluginLink,
  status,
  statusPending,
}: Readonly<{
  provider: LookupProviderDef;
  module: LookupModuleInfo | undefined;
  pluginLink: LinkProps;
  status: LookupProviderStatus | undefined;
  statusPending: boolean;
}>) {
  return (
    <>
      <Identity icon={<Radar size={22} />} title={escapeControl(provider.name || provider.id || "")}>
        {module?.plugin ? (
          <a className="text-link" {...pluginLink}>{escapeControl(moduleLabel(provider.module ?? "", true, module.name))}</a>
        ) : (
          <span>{escapeControl(moduleLabel(provider.module ?? "—", false, module?.name))}</span>
        )}
        {module?.waiting && <> · <WaitingState off={module.off} /></>}
        {status && !module?.waiting && (
          <>
            {" · "}
            <State tone={lookupStateTone(status.state)}>{lookupStateLabel(status.state)}</State>
          </>
        )}
        {statusPending && <> · <Loading layout="text">Loading provider state…</Loading></>}
      </Identity>
      {module?.waiting && (
        <WaitsForPlugin reason={module.waiting} plugin={{ module: module.id, name: module.name, off: module.off }} lookup link={pluginLink} />
      )}
    </>
  );
}

/** A new provider with what is set in this one. The verdict rules of a DNS provider get IDs of their own. */
function copyOfLookup(source: LookupProviderDef, view: ResolvedView, providers: readonly LookupProviderDef[]): ProviderCopy<LookupProviderDef> {
  const copy = providerCopy(source, view, providers);
  const rules = source.module === "dns" ? getNested(asRecord(copy.resolved.stored), ["config", "rules"]) : undefined;
  if (!Array.isArray(rules)) return copy;
  const own = rules.map((rule) => ({ ...asRecord(rule), id: generateRuleUuidHex() }));
  return { ...copy, resolved: { ...copy.resolved, stored: setNested(asRecord(copy.resolved.stored), ["config", "rules"], own) } };
}

export function LiveLookupInspector({
  providerId,
  tab: routeTab,
  setTab,
  go,
  dismiss,
  range,
  onRangeChange,
}: Readonly<{
  providerId: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
}>) {
  // Until a copy can start, its settings say what is missing.
  const tab = routeTab === "Duplicate" ? "Settings" : routeTab;
  const saveName = useRenameEntity("lookup-providers", providerId);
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

  const provider = providersQuery.data?.find((p) => p.id === providerId);
  const status = statusQuery.data;
  const edges = edgesQuery.data ?? [];
  const edgesLoaded = edgesQuery.isSuccess;
  const requireEdges = isLookupProviderSync(providerId, profilesQuery.data ?? []) && edges.length > 0;
  const module = moduleOf(modulesQuery.data, provider?.module);
  const isPlugin = module?.plugin ?? false;
  const pluginLink = go.link("plugins", provider?.module ?? "");

  async function handleTestNow() {
    setTestError("");
    setTestReloading(false);
    try {
      const res = await testMutation.mutateAsync(providerId);
      setLastTest(res);
      notify(`Self-test finished: ${label(SELF_TEST_RESULT, res.result).toLowerCase()}`);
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

  // Until the groups and what they use are read, the saved one would look missing.
  const choicesPending =
    groupsQuery.isPending ||
    upstreamsQuery.isPending ||
    proxiesQuery.isPending ||
    (modulesQuery.isPending && !hasOwnLookupForm(provider?.module ?? ""));
  const choices = {
    modules: modulesQuery.data ?? [],
    modulesState: toChoiceState(modulesQuery),
    groups: groupsQuery.data ?? [],
    groupsState: toChoiceState(groupsQuery),
    upstreams: upstreamsQuery.data ?? [],
    proxies: proxiesQuery.data ?? [],
    proxiesState: toChoiceState(proxiesQuery),
    edges,
    bundles: bundlesQuery.data,
    bundlesState: toChoiceState(bundlesQuery),
    secrets: secretsQuery.data ?? [],
    trustStores: trustStoresQuery.data,
    pluginLink,
  };
  const { view: copyView, problem: duplicateProblem } = copySource(resolvedQuery);
  const copy = useCopySeed(
    routeTab === "Duplicate",
    provider && copyView && !choicesPending ? () => copyOfLookup(provider, copyView, providersQuery.data ?? []) : undefined,
  );
  if (copy) {
    return (
      <CopyPanel title="Duplicate lookup provider" onClose={() => setTab("Settings")}>
        {(close) => (
          <LookupSettingsForm
            {...choices}
            provider={copy.provider}
            resolved={copy.resolved}
            requireEdges={false}
            copy={{ providers: providersQuery.data ?? [], missing: copy.missing, onCreated: (id) => go("lookups", id), cancel: close }}
          />
        )}
      </CopyPanel>
    );
  }

  function renderBody() {
    if (providersQuery.isPending) {
      return (
        <Panels tab={tab} setTab={setTab} items={loadingPanels(["Overview", "Settings"], tab, "Loading lookup provider…")} />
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
        <LookupIdentity
          provider={provider}
          module={module}
          pluginLink={pluginLink}
          status={status}
          statusPending={statusQuery.isPending}
        />
        {status && <LookupAlertBanner status={status} go={go} />}
        <CheckedQueriesSection providerId={providerId} range={range} onRangeChange={onRangeChange} go={go} />
        <LookupHealthSection providerId={providerId} range={range} onRangeChange={onRangeChange} />
        {statusQuery.isPending && (
          <>
            <Section title="Self-test">
              <Loading rows={6}>Loading provider status…</Loading>
            </Section>
            <Section title="Verdict cache & clearing">
              <Loading rows={6}>Loading verdict cache…</Loading>
            </Section>
            <Section title="Sender activity">
              <Loading rows={6}>Loading sender activity…</Loading>
            </Section>
          </>
        )}
        {statusQuery.error && (
          <ReadErrorNote
            title="Could not load provider status"
            error={statusQuery.error}
            inCard={!status}
            onRetry={() => void statusQuery.refetch()}
          />
        )}
        {status && (
          <>
            <QuickActions>
              {asString(asRecord(status.self_test).name) ? (
                <ActionHint hint="Ask this provider for the self-test domain now and compare its verdict with the expected one.">
                  <button type="button" className="action secondary" disabled={testMutation.isPending} onClick={() => void handleTestNow()}>
                    <FlaskConical size={14} /> {testMutation.isPending ? "Testing…" : "Test now"}
                  </button>
                </ActionHint>
              ) : (
                <UnavailableAction reason={isPlugin ? NO_PLUGIN_SELF_TEST : NO_SELF_TEST}>
                  <FlaskConical size={14} /> Test now
                </UnavailableAction>
              )}
              <Action
                label={flushMutation.isPending ? "Clearing…" : "Clear cache"}
                hint="Forget this provider’s stored verdicts on Core and every gateway, so that names are looked up again."
                title={`Clear all cached verdicts for ${escapeControl(provider.name || providerId)}?`}
                submit="Clear all caches"
                icon={<Eraser size={14} />}
                apply={handleFlushAll}
              >
                <p>
                  Clear cached verdicts for <strong>{escapeControl(provider.name || providerId)}</strong> on{" "}
                  <strong>Picket Core</strong> and advance the cache generation across all gateways running this provider.
                </p>
              </Action>
            </QuickActions>
            <SelfTestSection
              providerName={provider.name || providerId}
              isPlugin={isPlugin}
              status={status}
              lastResult={lastTest}
              testError={testError}
              testReloading={testReloading}
              testing={testMutation.isPending}
              onTest={() => void handleTestNow()}
            />
            <CacheFlushSection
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
        <RecentLookupsSection providerId={providerId} go={go} />
        <LiveReferences
          kind="lookup_provider"
          id={providerId}
          go={go}
          emptyUsedBy="Not attached to any saved profile."
        />
      </>
    );

    let settings: ReactNode;
    if (resolvedQuery.data && !choicesPending) {
      settings = (
        <LookupSettingsForm
          provider={provider}
          resolved={resolvedQuery.data}
          onReloadResolved={() => {
            void providersQuery.refetch();
            return resolvedQuery.refetch();
          }}
          {...choices}
          requireEdges={requireEdges}
          duplicateProblem={duplicateProblem}
          onDuplicate={() => setTab("Duplicate")}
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
      settings = (
        <LoadingCards
          cards={[
            ["Lookup provider settings", 2],
            ...loadingModuleCards(provider),
            // These two are folded.
            ["Timeouts & failure handling", 0],
            ["Verdict cache lifetimes", 0],
            ["Scope", 3],
          ]}
        >
          Loading provider settings…
        </LoadingCards>
      );
    }

    const deleteSection = (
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
          go.list();
          notify("Lookup provider deleted");
        }}
      />
    );

    return (
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          { label: "Overview", content: overview },
          { label: "Settings", content: <>{settings}{deleteSection}</> },
        ]}
      />
    );
  }

  return (
    <InspectorShell
      title={escapeControl(provider?.name || providerId)}
      rename={provider ? { id: providerId, name: provider.name || providerId, save: saveName } : undefined}
      dismiss={dismiss}
    >
      {renderBody()}
    </InspectorShell>
  );
}
