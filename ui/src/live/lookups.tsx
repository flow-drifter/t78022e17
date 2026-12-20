import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode, type SyntheticEvent } from "react";
import { Dialog } from "@base-ui/react/dialog";
import { ArrowUpRight, Eraser, FlaskConical, Globe, Plus, Radar, X } from "lucide-react";
import { ApiError, StaleEntity, errorMessage } from "@/api/errors";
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
  useTestLookupProvider,
} from "@/api/queries/lookups";
import type {
  BundleDef,
  EdgeView,
  LogRecord,
  LookupFlushed,
  LookupInstance,
  LookupModuleInfo,
  LookupProviderDef,
  LookupProviderStatus,
  LookupView,
  ProxyDef,
  ResolvedView,
  SecretView,
  SelfTestView,
  TrustStoreDef,
  UpstreamDef,
  UpstreamGroupDef,
} from "@/api/types";
import { asReason, reasonWords } from "@/features/queries/reason";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { deepEqual } from "@/lib/merge";
import { escapeControl } from "@/lib/text";
import { useShellOverlay } from "../../console/overlay-context";
import {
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
  type FactRow,
} from "../../console/primitives";
import { fmt, lowerLabel, names, pages, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { isLookupProviderSync } from "./dns-groups";
import {
  asRecord,
  asString,
  liveListCount,
  lookupStateLabel,
  lookupStateTone,
  omitKey,
  shouldSelectLiveRow,
  slugify,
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
import { EntityConflictBanner, InspectorErrorState, LiveDeleteSection, LiveReferences } from "./references";
import { mapWriteError } from "./write-feedback";

const pendingCreateWarnings = new Map<string, string[]>();

function comparableLookupStored(raw: unknown): Record<string, unknown> {
  // Exclude volatile server-managed fields updated asynchronously by self-tests or cache flushes.
  return omitKey(omitKey(asRecord(raw), "last_self_test"), "cache_generation");
}

function SavedWarningsNote({
  warnings,
  onDismiss,
}: Readonly<{
  warnings: readonly string[];
  onDismiss: () => void;
}>) {
  if (warnings.length === 0) return null;
  return (
    <div role="status">
      <Note
        severity="warning"
        title="Saved with warnings"
        action={
          <button type="button" className="text-link" onClick={onDismiss}>
            Dismiss
          </button>
        }
      >
        <ul>
          {warnings.map((w) => (
            <li key={w}>{w}</li>
          ))}
        </ul>
      </Note>
    </div>
  );
}

function degradedMessage(status: LookupProviderStatus): { severity: "critical" | "warning"; title: string; body: ReactNode } {
  const retryPart = status.retry_at ? <> Next retry at {timestamp(status.retry_at)}.</> : null;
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
        body: <>Requests are backed off after rate limiting.{retryPart} Cached verdicts remain available.</>,
      };
    case "refused":
      return {
        severity: "warning",
        title: "Provider refusing requests",
        body: <>Requests are paused after repeated access refusals.{retryPart} Cached verdicts remain available.</>,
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

function instanceName(inst: LookupInstance, edges: EdgeView[]): string {
  if (inst.where === "core") return "Picket Core";
  const found = edges.find((e) => e.id === inst.where);
  return escapeControl(found?.name || inst.where);
}

function LookupInstancesSection({
  providerId,
  instances,
  edges,
  onEdgeFlush,
  edgeFlushPending,
}: Readonly<{
  providerId: string;
  instances: LookupInstance[];
  edges: EdgeView[];
  onEdgeFlush: (edgeId: string) => void;
  edgeFlushPending: boolean;
}>) {
  return (
    <Section title="Sender activity">
      {instances.length === 0 ? (
        <p>No active instances reported yet.</p>
      ) : (
        instances.map((inst) => {
          const isEdge = inst.where !== "core";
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
              value:
                inst.flush_state === "confirmed" ? (
                  <State tone="green">Confirmed</State>
                ) : (
                  <State tone="amber">Pending confirmation</State>
                ),
            },
          ];
          if (inst.retry_at) rows.push({ label: "Next retry", value: timestamp(inst.retry_at) });
          return (
            <div key={`${providerId}:${inst.where}`} className="live-subcard">
              <div className="provider-order">
                <strong>{instanceName(inst, edges)}</strong>
                {isEdge && inst.online && (
                  <button
                    type="button"
                    className="text-link"
                    disabled={edgeFlushPending}
                    onClick={() => onEdgeFlush(inst.where)}
                  >
                    Clear gateway cache
                  </button>
                )}
              </div>
              <FactList rows={rows} />
            </div>
          );
        })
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

function CacheFlushSection({
  status,
  flushReceipt,
  flushError,
  flushing,
  onFlush,
}: Readonly<{
  status: LookupProviderStatus;
  flushReceipt: LookupFlushed | null;
  flushError: string;
  flushing: boolean;
  onFlush: () => void;
}>) {
  const flushTone = status.flush_state === "confirmed" ? "green" : "amber";
  const flushLabel = status.flush_state === "confirmed" ? "Confirmed" : "Pending confirmation";
  const receiptIndex = flushReceipt
    ? status.flush_history.findIndex((rec) => rec.cache_generation === flushReceipt.cache_generation)
    : -1;
  const receiptConfirmedNow =
    flushReceipt !== null &&
    (flushReceipt.confirmed ||
      (status.cache_generation === flushReceipt.cache_generation && status.flush_state === "confirmed"));
  const showReceipt = flushReceipt !== null && receiptIndex <= 0;

  return (
    <Section title="Verdict cache & clearing">
      <FactList
        rows={[
          { label: "Cached verdicts", value: fmt(status.verdicts) },
          { label: "Blocks retained", value: fmt(status.blocks) },
          { label: "Queued lookups", value: fmt(status.queue) },
          { label: "Cache generation", value: escapeControl(status.cache_generation.slice(0, 16)) },
          { label: "Flush state", value: <State tone={flushTone}>{flushLabel}</State> },
        ]}
      />
      <QuickActions>
        <button type="button" className="action secondary" disabled={flushing} onClick={onFlush}>
          <Eraser size={14} /> {flushing ? "Clearing…" : "Clear cache"}
        </button>
      </QuickActions>
      {flushError && (
        <Note severity="warning" title="Could not clear cache">
          <p>{flushError}</p>
        </Note>
      )}
      {showReceipt && (
        <Note
          severity={receiptConfirmedNow ? undefined : "warning"}
          title={receiptConfirmedNow ? "Cache flush confirmed" : "Cache flush requested (pending confirmation)"}
        >
          <p>
            {receiptConfirmedNow
              ? `Generation ${escapeControl(flushReceipt.cache_generation.slice(0, 16))} confirmed across all targets.`
              : `Generation ${escapeControl(flushReceipt.cache_generation.slice(0, 16))} requested; waiting on gateways: ${flushReceipt.pending_edges.map(escapeControl).join(", ")}.`}
          </p>
        </Note>
      )}
      {status.flush_history.length > 0 && (
        <div className="live-subcard">
          <strong>Recent cache flushes</strong>
          <FactList
            rows={status.flush_history.slice(0, 5).map((rec) => {
              const scopeLabel =
                rec.scope === "edge" && rec.edge ? `Gateway ${escapeControl(rec.edge)}` : "Core & gateways";
              return {
                label: `${scopeLabel} (${escapeControl(rec.cache_generation.slice(0, 8))})`,
                value: (
                  <span>
                    {rec.confirmed ? (
                      <State tone="green">Confirmed {rec.confirmed_at ? relativeTime(rec.confirmed_at) : ""}</State>
                    ) : (
                      <State tone="amber">Requested {relativeTime(rec.requested_at)} (pending)</State>
                    )}
                  </span>
                ),
              };
            })}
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

function buildRecentVerdictRows(
  log: LogRecord,
  providerId: string,
  providerNames: ReadonlyMap<string, string>,
  flagged: ReadonlySet<string>,
): FactRow[] {
  const entries = (log.provider_lookups ?? []).filter((l) => l.provider === providerId);
  const rows: FactRow[] = [];

  if (entries.length === 0) {
    rows.push({
      key: "verdict-missing",
      label: "Provider verdict",
      value: <State tone="gray">No verdict available</State>,
    });
  } else {
    entries.forEach((lookup, idx) => {
      const suffix = entries.length > 1 ? ` #${idx + 1}` : "";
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
  }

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
      title="Recent provider verdicts"
      action={
        <a
          className="text-link"
          {...go.link("queries", undefined, undefined, undefined, undefined, { lookup_provider: providerId })}
        >
          View queries <ArrowUpRight size={14} />
        </a>
      }
    >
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
  const [editBaseStored, setEditBaseStored] = useState<Record<string, unknown> | null>(null);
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
      setEditBaseStored(comparableLookupStored(resolved.stored));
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
    setEditBaseStored(null);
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
    const baseSnapshot = editBaseStored ?? comparableLookupStored(resolved.stored);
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
              if (!deepEqual(comparableLookupStored(fresh.stored), baseSnapshot)) {
                throw new StaleEntity(fresh);
              }
            },
      });
      const warnings = outcome.warnings.map((w) => w.message).filter(Boolean);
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
      <SavedWarningsNote warnings={savedWarnings} onDismiss={() => onSavedWarnings([])} />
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
  const [idOverride, setIdOverride] = useState("");
  const [draft, setDraft] = useState<LookupIntentDraft>(() => emptyLookupIntent("dns"));
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const computedId = idOverride.trim() || slugify(draft.name);
  const effective = asRecord(preview.view?.effective);
  const presetProblem = preview.view?.preset_problem ?? undefined;
  const defaultsReady = preview.status === "ready";
  const dnsPresets = modules.find((m) => m.id === "dns")?.presets ?? [];

  const wasOpenRef = useRef(false);
  useEffect(() => {
    if (open && !wasOpenRef.current) {
      const starter = emptyLookupIntent("dns");
      preview.schedule(starter.module, buildLookupPayload("new-lookup", { ...starter, name: "New lookup" }));
    }
    wasOpenRef.current = open;
  }, [open, preview]);

  function resetForm() {
    preview.cancel(true);
    setIdOverride("");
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
      buildLookupPayload(computedId || "new-lookup", { ...next, name: next.name || "New lookup" }),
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
    try {
      const outcome = await saveProvider.mutateAsync({ body: buildLookupPayload(computedId, draft) });
      const warnings = outcome.warnings.map((w) => w.message).filter(Boolean);
      if (warnings.length > 0) {
        pendingCreateWarnings.set(computedId, warnings);
      }
      notify(warnings.length > 0 ? "Lookup provider created with warnings" : "Lookup provider created");
      resetForm();
      onOpenChange(false);
      onCreated(computedId);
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
            <div className="field">
              <label htmlFor="new-lookup-id">ID</label>
              <input
                id="new-lookup-id"
                aria-label="ID"
                aria-invalid={fieldErrors.id ? true : undefined}
                aria-describedby={fieldErrors.id ? "new-lookup-id-error" : undefined}
                placeholder={computedId}
                value={idOverride}
                onChange={(e) => {
                  clearErrors();
                  setIdOverride(e.target.value);
                }}
              />
              {fieldErrors.id && (
                <span id="new-lookup-id-error" className="field-error" role="alert">
                  {fieldErrors.id}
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
  const modulesQuery = useLookupModules();
  const groupsQuery = useEntities("upstream-groups");
  const upstreamsQuery = useEntities("upstreams");
  const proxiesQuery = useEntities("proxies");
  const bundlesQuery = useEntities("bundles");
  const secretsQuery = useSecrets();
  const trustStoresQuery = useEntities("trust-stores");
  const [creating, setCreating] = useState(false);

  const providers = providersQuery.data ?? [];
  const needle = search.trim().toLowerCase();
  const visible = providers.filter((p) => {
    if (!needle) return true;
    return [p.name, p.id, p.module, p.category]
      .filter((v): v is string => typeof v === "string")
      .some((v) => v.toLowerCase().includes(needle));
  });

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
      <div className="grid-scroll">
        <table aria-label="Lookup providers" className="grid lookups">
          <thead>
            <tr>
              <th>Provider</th>
              <th>Module</th>
              <th className="col-secondary">Category</th>
              <th className="col-secondary">Preset</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((p) => {
              const id = p.id ?? "";
              const presetId = asString(asRecord(p.preset).id);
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
                  <td>{escapeControl(p.module ?? "—")}</td>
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
  const requireEdges = isLookupProviderSync(providerId, profilesQuery.data ?? []) && edges.length > 0;

  async function handleTestNow() {
    setTestError("");
    setTestReloading(false);
    try {
      const res = await testMutation.mutateAsync(providerId);
      setLastTest(res);
      notify(`Self-test finished: ${res.result}`);
    } catch (e) {
      setTestReloading(e instanceof ApiError && e.status === 409);
      setTestError(errorMessage(e));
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
    setFlushError("");
    try {
      await edgeFlushMutation.mutateAsync({ edgeId, providerId });
      notify("Gateway cache flush requested");
    } catch (e) {
      setFlushError(errorMessage(e));
    }
  }

  function renderBody() {
    if (providersQuery.isPending) return <div className="tab-body"><p>Loading lookup provider…</p></div>;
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
        <SavedWarningsNote warnings={savedWarnings} onDismiss={() => setSavedWarnings([])} />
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
              status={status}
              flushReceipt={flushReceipt}
              flushError={flushError}
              flushing={flushMutation.isPending}
              onFlush={() => void handleFlushAll()}
            />
            <LookupInstancesSection
              providerId={providerId}
              instances={status.instances}
              edges={edges}
              onEdgeFlush={(edgeId) => void handleEdgeFlush(edgeId)}
              edgeFlushPending={edgeFlushMutation.isPending}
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

    const settings = resolvedQuery.data ? (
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
    ) : resolvedQuery.error ? (
      <InspectorErrorState
        title="Could not load provider settings"
        error={resolvedQuery.error}
        onRetry={() => void resolvedQuery.refetch()}
      />
    ) : (
      <p data-settings-loading="true">Loading provider settings…</p>
    );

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
