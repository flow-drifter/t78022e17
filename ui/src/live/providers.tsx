import { type Dispatch, type ReactNode, type SetStateAction, useEffect, useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  FolderGit2,
  Plus,
  RefreshCw,
  ScanSearch,
} from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { nextOrder, readOrder } from "@/api/order";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useReferences, useSecrets } from "@/api/queries/core";
import {
  invalidateConfig,
  invalidateProviders,
  useDeleteEntity,
  useEntities,
  useSaveEntity,
} from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import {
  useApplyProviderFiles,
  useCheckProviderNow,
  useDownloadModules,
  useProbeProviderFiles,
  useProviderChecks,
  useProviderDiscoveries,
  useProviderListing,
  useProviderResolved,
  useProviderSkipped,
  useProviderStatus,
  useProviderStatuses,
} from "@/api/queries/lists";
import type { BareIps, DomainsAs, FeedFormat, FormatPreview, SqsSubscription } from "@/api/schema";
import { session } from "@/api/session";
import type {
  ApplyFileAdd,
  ApplyFilesRequest,
  BundleDef,
  CheckNow,
  Discoveries,
  FeedDef,
  FeedProviderDef,
  ModuleInfo,
  Page,
  PendingFeed,
  ProviderCheckView,
  ProviderFile,
  ProviderStatus,
  ResolvedView,
  SkippedCounts,
  SqsQueueDef,
} from "@/api/types";
import { at, keysOf, put } from "@/features/lists/inherit";
import { FEED_FORMATS, formatOptionKeys, moduleFormats } from "@/lib/feed-formats";
import { parseTime, timeOrder } from "@/lib/format";
import { changingEdits, untouchedSwitches } from "@/lib/plugin-config";
import { WaitsForPlugin } from "../../console/plugins";
import { formSchema, moduleChoices, moduleLabel, startConfig } from "@/lib/plugins";
import { generateEntityId } from "@/lib/ids";
import { BARE_IPS, CHECK_TRIGGER, DOMAINS_AS } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  DisabledMark,
  Action,
  ActionHint,
  Choice,
  FactList,
  HeaderLink,
  Identity,
  InlineEdit,
  LinkRow,
  ListSearch,
  Note,
  PanelAction,
  Panels,
  QuickActions,
  Section,
  State,
  Toggle,
  UnavailableAction,
  type Dependency,
  type PanelItem,
} from "../../console/primitives";
import { useShellOverlay } from "../../console/overlay-context";
import { countLabel, fmt, queryTime, type Go, type LinkProps, type LiveFilters, type SelectTab } from "../../console/routes";
import { CursorPagination, useListPage } from "../../console/table";
import { relativeTime, timestamp } from "../../console/time";
import { useView } from "../../console/view-state";
import { profilesWithBundles } from "./bundle-helpers";
import { nameIn } from "./entity-name";
import { InspectorShell, useRenameEntity } from "./inspector-shell";
import { Loading, LoadingCards, loadingPanels } from "./loading";
import { bundleAcceptsFormat, feedFormatLabel } from "./download-url";
import { allRulesText, bareNamesText, IncludedFilesNote, NothingForDnsNote } from "./feed-history";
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
import { FIELD_HELP } from "./field-help";
import { FailedCheckNote, failedCheckAlert, lastFailure } from "./failed-check";
import { Field } from "./field";
import {
  composeProviderSettingsSave,
  fetchProviderResolved,
  formatConflictMessage,
  IntentConflictError,
  isIntentChangedError,
  nextIntentConflict,
  resolveIntentChangedConflict,
  type IntentBaseline,
  type IntentConflict,
} from "./intent-conflict";
import { useCreateRoute } from "./create-route";
import { useLiveSession } from "./provider";
import { NestedCreateDialog } from "./nested-create";
import { archiveRefusalLabel, ProviderCheckHistorySection } from "./provider-checks";
import {
  initialDiscoveryReviewState,
  ProviderDiscoveryReviewSection,
  type DiscoveryReviewState,
} from "./provider-discoveries";
import {
  PresetInstallOutcomeBanner,
  presetIdOf,
  presetInstallToastMessage,
  ProviderPresetSection,
  type PresetInstallOutcome,
  useFeedPreset,
} from "./provider-presets";
import {
  applySource,
  isSourceDraftDirty,
  ProviderSource,
  SHOWN_WITHOUT_VALUE,
  validateProviderSourceDraft,
  withKnownEdits,
  type SourceDraft,
} from "./provider-source";
import {
  buildProviderTrigger,
  isTriggerDraftDirty,
  ProviderTriggerEditor,
  validateTriggerDraft,
  type TriggerDraft,
} from "./provider-trigger";
import { asRecord } from "./helpers";
import { ListFilters } from "./filter-menu";
import { ListPage, ListRow } from "./list-page";
import { sortedList, stateValue, timeValue } from "./sorting";
import { describeQueueActivity } from "./queue-activity";
import { PageReadNote, ReadErrorNote } from "./read-note";
import { EntityConflictBanner, LiveDeleteSection, type ReloadEntity, useEntityConflictReload } from "./references";
import { RecordRow, RecordTable } from "./record-table";
import { mapWriteError } from "./write-feedback";

const LISTING_PAGE_LIMIT = 50;
const SKIPPED_PAGE_LIMIT = 50;
const MAX_PROBE_BATCH = 50;
const CHECK_POLL_MS = 3000;
const MAX_TIMEOUT_MS = 2_147_483_647;
const MAX_OBSERVED_CHECK_POLLS = 60;
const MAX_EARLY_CHECK_POLLS = 10;
const MAX_CHECK_POLL_ERRORS = 5;

type StatusReadState = "loading" | "error" | "ready";
type ListsFilesCapability = "loading" | "error" | "lists" | "single";

function skippedTotal(skipped: SkippedCounts | undefined): number {
  if (!skipped) return 0;
  return skipped.provider_cap + skipped.install_limit + skipped.pending;
}

function skippedLimitTotal(skipped: SkippedCounts | undefined): number {
  if (!skipped) return 0;
  return skipped.provider_cap + skipped.install_limit;
}

function skippedReasonBadge(reason: string): { label: string; tone: string } {
  if (reason === "provider_cap") return { label: "Provider cap", tone: "amber" };
  if (reason === "install_limit") return { label: "Install limit", tone: "amber" };
  if (reason === "pending") return { label: "Pending", tone: "blue" };
  return { label: escapeControl(reason), tone: "gray" };
}

function skippedSummaryParts(skipped: SkippedCounts): string[] {
  const parts: string[] = [];
  if (skipped.provider_cap > 0) {
    parts.push(`${fmt(skipped.provider_cap)} over the per-provider cap (${fmt(skipped.cap)})`);
  }
  if (skipped.install_limit > 0) {
    parts.push(`${fmt(skipped.install_limit)} over the installation feed limit (${fmt(skipped.limit)})`);
  }
  if (skipped.pending > 0) {
    parts.push(`${fmt(skipped.pending)} waiting to be added`);
  }
  return parts;
}

type ProviderCheckResult = "started" | "queued" | "scheduled";

interface ProviderCheckAsk {
  phase: ProviderCheckResult;
  origin: ProviderCheckResult;
  at: string | null;
  answered: number;
  preClickLastCheck: string | null;
  baselineCheckId: number | null;
  anchoredLastCheck: string | null | undefined;
  sawRunning: boolean;
  earlyAllowed?: boolean;
  ended?: {
    failed: boolean;
    settledLastCheck: string | null;
  };
}

type ProviderCheckProgress =
  | { state: "scheduled"; at: string | null }
  | { state: "queued" }
  | { state: "checking"; origin: ProviderCheckResult }
  | { state: "completed"; settledLastCheck: string | null }
  | { state: "failed"; settledLastCheck: string | null };

function parseCheckResult(result: string): ProviderCheckResult {
  if (result === "started" || result === "queued") return result;
  return "scheduled";
}

function isStatusLatestCheckFailed(status: ProviderStatus): boolean {
  if (!status.failing_since) return false;
  return !status.last_ok || timeOrder(status.last_check, status.last_ok) > 0;
}

function providerCheckNotification(res: CheckNow): string {
  const kind = parseCheckResult(res.result);
  if (kind === "started") return "Provider check started";
  if (kind === "queued") return "Provider check queued behind the running check";
  return res.at && parseTime(res.at) ? `Provider check scheduled for ${queryTime(res.at)}` : "Provider check scheduled";
}

function settleProviderCheck(ask: ProviderCheckAsk, status: ProviderStatus): ProviderCheckAsk {
  return {
    ...ask,
    ended: {
      failed: isStatusLatestCheckFailed(status),
      settledLastCheck: status.last_check ?? null,
    },
  };
}

function deferProviderCheck(ask: ProviderCheckAsk, status: ProviderStatus): ProviderCheckAsk {
  return {
    ...ask,
    phase: "scheduled",
    at: status.next_check ?? null,
    anchoredLastCheck: status.last_check ?? null,
    sawRunning: false,
    earlyAllowed: false,
  };
}

function hasLastCheckAdvanced(lastCheck: string | null, baseline: string | null): boolean {
  return lastCheck !== null && timeOrder(lastCheck, baseline) > 0;
}

function maxIsoTime(...values: (string | null | undefined)[]): string | null {
  let best: string | null = null;
  for (const v of values) {
    if (!v) continue;
    if (best === null || timeOrder(v, best) > 0) best = v;
  }
  return best;
}

function settleOrDefer(ask: ProviderCheckAsk, status: ProviderStatus): ProviderCheckAsk {
  const baseline = ask.anchoredLastCheck === undefined ? ask.preClickLastCheck : ask.anchoredLastCheck;
  if (hasLastCheckAdvanced(status.last_check ?? null, baseline) || !status.next_check) {
    return settleProviderCheck(ask, status);
  }
  return deferProviderCheck(ask, status);
}

function advanceStartedCheck(ask: ProviderCheckAsk, status: ProviderStatus): ProviderCheckAsk {
  if (!status.checking) return settleOrDefer(ask, status);
  return ask.anchoredLastCheck === undefined ? { ...ask, anchoredLastCheck: status.last_check ?? null } : ask;
}

function advanceQueuedCheck(ask: ProviderCheckAsk, status: ProviderStatus): ProviderCheckAsk {
  const lastCheck = status.last_check ?? null;
  if (status.checking) {
    if (ask.anchoredLastCheck === undefined) return { ...ask, anchoredLastCheck: lastCheck };
    if (!ask.sawRunning && hasLastCheckAdvanced(lastCheck, ask.anchoredLastCheck)) {
      return { ...ask, anchoredLastCheck: lastCheck, sawRunning: true };
    }
    return ask;
  }
  if (ask.sawRunning) return settleOrDefer(ask, status);
  return status.next_check ? deferProviderCheck(ask, status) : settleProviderCheck(ask, status);
}

function validIso(value: string | null): string | null {
  return value && parseTime(value) ? value : null;
}

function hasScheduledCheckFinished(ask: ProviderCheckAsk, status: ProviderStatus): boolean {
  const lastCheck = status.last_check ?? null;
  const anchored = ask.anchoredLastCheck;
  const scheduledAt = validIso(ask.at);
  if (!scheduledAt) {
    return anchored !== undefined && hasLastCheckAdvanced(lastCheck, anchored);
  }
  const pastAnchor = anchored === undefined || hasLastCheckAdvanced(lastCheck, anchored);
  if (!pastAnchor) return false;
  if (lastCheck !== null && timeOrder(lastCheck, scheduledAt) >= 0) {
    return true;
  }
  if (!ask.earlyAllowed && !ask.sawRunning) return false;
  if (anchored === undefined || !hasLastCheckAdvanced(lastCheck, anchored)) return false;
  const nextCheck = validIso(status.next_check ?? null);
  return !nextCheck || timeOrder(nextCheck, scheduledAt) !== 0;
}

function advanceScheduledCheck(ask: ProviderCheckAsk, status: ProviderStatus): ProviderCheckAsk {
  const lastCheck = status.last_check ?? null;
  if (status.checking) {
    let nextAnchor: string | null | undefined;
    if (ask.sawRunning) {
      nextAnchor = ask.anchoredLastCheck === undefined ? lastCheck : ask.anchoredLastCheck;
    } else {
      nextAnchor = maxIsoTime(ask.anchoredLastCheck, lastCheck);
    }
    if (ask.sawRunning && nextAnchor === ask.anchoredLastCheck) return ask;
    return { ...ask, sawRunning: true, anchoredLastCheck: nextAnchor };
  }
  if (hasScheduledCheckFinished(ask, status)) {
    return settleProviderCheck(ask, status);
  }
  if (ask.sawRunning) {
    return status.next_check ? deferProviderCheck(ask, status) : settleProviderCheck(ask, status);
  }
  const nextAnchor = maxIsoTime(ask.anchoredLastCheck, lastCheck);
  return ask.anchoredLastCheck === undefined || nextAnchor !== ask.anchoredLastCheck
    ? { ...ask, anchoredLastCheck: nextAnchor }
    : ask;
}

function advanceProviderCheck(ask: ProviderCheckAsk, status: ProviderStatus | undefined): ProviderCheckAsk {
  if (ask.ended || !status || readOrder(status) <= ask.answered) return ask;
  if (ask.phase === "started") return advanceStartedCheck(ask, status);
  if (ask.phase === "queued") return advanceQueuedCheck(ask, status);
  return advanceScheduledCheck(ask, status);
}

function progressOfProviderCheck(ask: ProviderCheckAsk): ProviderCheckProgress {
  if (ask.ended) {
    return ask.ended.failed
      ? { state: "failed", settledLastCheck: ask.ended.settledLastCheck }
      : { state: "completed", settledLastCheck: ask.ended.settledLastCheck };
  }
  if (ask.sawRunning) return { state: "checking", origin: ask.origin };
  if (ask.phase === "queued") return { state: "queued" };
  return { state: "scheduled", at: ask.at };
}

function providerCheckPollMs(
  ask: ProviderCheckAsk | null,
  providerEnabled: boolean | undefined,
  status: ProviderStatus | undefined,
  allowEarlyPoll = true,
): number | false {
  if (!ask || providerEnabled === false || status?.enabled === false) return false;
  const next = advanceProviderCheck(ask, status);
  if (next.ended) return false;
  if (next.sawRunning || next.phase === "queued") return CHECK_POLL_MS;
  if (next.earlyAllowed && allowEarlyPoll) return CHECK_POLL_MS;
  const atMs = parseTime(next.at)?.getTime() ?? null;
  if (atMs === null) return CHECK_POLL_MS;
  return Math.max(CHECK_POLL_MS, Math.min(atMs - Date.now(), MAX_TIMEOUT_MS));
}

interface PollTracker {
  lastSuccessAt: number;
  errorCountAtSuccess: number;
  observedPolls: number;
  lastObservedAt: number;
  wasObservedChecking: boolean;
  earlyPolls: number;
  lastEarlyAt: number;
}

function resetObservedTracker(tracker: PollTracker) {
  tracker.wasObservedChecking = false;
  tracker.observedPolls = 0;
  tracker.lastObservedAt = 0;
}

function observedCheckKey(providerId: string, status: ProviderStatus | undefined): string | null {
  return status?.checking ? `${providerId}:${status.last_check ?? ""}` : null;
}

function nextAskedPollInterval(
  tracker: PollTracker,
  ask: ProviderCheckAsk,
  providerEnabled: boolean | undefined,
  data: ProviderStatus | undefined,
  dataUpdatedAt: number,
): number | false {
  let allowEarlyPoll = true;
  if (ask.earlyAllowed && !ask.sawRunning && ask.phase === "scheduled") {
    if (dataUpdatedAt > tracker.lastEarlyAt) {
      if (tracker.lastEarlyAt > 0) tracker.earlyPolls += 1;
      tracker.lastEarlyAt = dataUpdatedAt;
    }
    allowEarlyPoll = tracker.earlyPolls < MAX_EARLY_CHECK_POLLS;
  }
  return providerCheckPollMs(ask, providerEnabled, data, allowEarlyPoll);
}

function nextObservedPollInterval(
  tracker: PollTracker,
  providerId: string,
  providerEnabled: boolean | undefined,
  data: ProviderStatus | undefined,
  dataUpdatedAt: number,
  onObservedStopped: (key: string) => void,
): number | false {
  if (providerEnabled === false || data?.enabled === false || !data?.checking) {
    return false;
  }
  if (dataUpdatedAt > tracker.lastObservedAt) {
    if (tracker.lastObservedAt > 0) tracker.observedPolls += 1;
    tracker.lastObservedAt = dataUpdatedAt;
  }
  if (tracker.observedPolls >= MAX_OBSERVED_CHECK_POLLS) {
    const key = observedCheckKey(providerId, data);
    if (key) onObservedStopped(key);
    return false;
  }
  return CHECK_POLL_MS;
}

function nextCheckPollInterval(opts: {
  tracker: PollTracker;
  providerId: string;
  providerEnabled: boolean | undefined;
  ask: ProviderCheckAsk | null;
  data: ProviderStatus | undefined;
  dataUpdatedAt: number;
  errorUpdateCount: number;
  onObservedStopped: (key: string) => void;
}): number | false {
  const { tracker, providerId, providerEnabled, ask, data, dataUpdatedAt, errorUpdateCount, onObservedStopped } = opts;
  if (dataUpdatedAt > tracker.lastSuccessAt) {
    tracker.lastSuccessAt = dataUpdatedAt;
    tracker.errorCountAtSuccess = errorUpdateCount;
  }
  if (errorUpdateCount - tracker.errorCountAtSuccess >= MAX_CHECK_POLL_ERRORS) {
    const key = ask ? null : observedCheckKey(providerId, data);
    if (key) onObservedStopped(key);
    return false;
  }
  if (ask) return nextAskedPollInterval(tracker, ask, providerEnabled, data, dataUpdatedAt);
  return nextObservedPollInterval(tracker, providerId, providerEnabled, data, dataUpdatedAt, onObservedStopped);
}

function invalidateProviderAfterCheck(qc: ReturnType<typeof useQueryClient>, providerId: string) {
  void qc.invalidateQueries({ queryKey: qk.providerStatus });
  void qc.invalidateQueries({ queryKey: qk.provider(providerId, "checks") });
  void qc.invalidateQueries({ queryKey: qk.provider(providerId, "listing") });
  void qc.invalidateQueries({ queryKey: qk.provider(providerId, "skipped") });
  void qc.invalidateQueries({ queryKey: qk.provider(providerId, "discoveries") });
  void qc.invalidateQueries({ queryKey: ["feeds"] });
  void qc.invalidateQueries({ queryKey: qk.config("feeds") });
}

function matchedProviderCheck(
  ask: ProviderCheckAsk,
  checks: readonly ProviderCheckView[],
  settledLastCheck: string | null,
): ProviderCheckView | undefined {
  const cutoff = ask.anchoredLastCheck === undefined ? ask.preClickLastCheck : ask.anchoredLastCheck;
  const fresh = checks.filter((c) => {
    if (cutoff !== null) return timeOrder(c.t, cutoff) > 0;
    if (ask.baselineCheckId !== null) return c.id > ask.baselineCheckId;
    return true;
  });
  if (fresh.length === 0) return undefined;
  if (settledLastCheck) {
    const exact = fresh.find((c) => c.t === settledLastCheck);
    if (exact) return exact;
  }
  return fresh[0];
}

function useProviderCheck(providerId: string, providerEnabled: boolean | undefined) {
  const qc = useQueryClient();
  const { notify } = useLiveSession();
  const checkNow = useCheckProviderNow();
  const [ask, setAsk] = useState<ProviderCheckAsk | null>(null);
  const [error, setError] = useState("");
  const [stoppedObservedKey, setStoppedObservedKey] = useState<string | null>(null);
  const reqIdRef = useRef(0);
  const pollTrackerRef = useRef<PollTracker>({
    lastSuccessAt: 0,
    errorCountAtSuccess: 0,
    observedPolls: 0,
    lastObservedAt: 0,
    wasObservedChecking: false,
    earlyPolls: 0,
    lastEarlyAt: 0,
  });

  const statusQuery = useProviderStatus(providerId, (query) =>
    nextCheckPollInterval({
      tracker: pollTrackerRef.current,
      providerId,
      providerEnabled,
      ask,
      data: query.state.data,
      dataUpdatedAt: query.state.dataUpdatedAt,
      errorUpdateCount: query.state.errorUpdateCount,
      onObservedStopped: setStoppedObservedKey,
    }),
  );

  const status = statusQuery.data;
  const nextAsk = ask ? advanceProviderCheck(ask, status) : null;
  if (nextAsk && nextAsk !== ask) {
    setAsk(nextAsk);
  }
  const activeAsk = nextAsk;
  const progress = activeAsk ? progressOfProviderCheck(activeAsk) : null;
  const currentObservedKey = !activeAsk ? observedCheckKey(providerId, status) : null;
  const isObservedPollStopped = currentObservedKey !== null && stoppedObservedKey === currentObservedKey;

  const settledAnswered = activeAsk?.ended ? activeAsk.answered : null;
  useEffect(() => {
    if (settledAnswered === null) return;
    invalidateProviderAfterCheck(qc, providerId);
  }, [providerId, qc, settledAnswered]);

  useEffect(() => {
    const state = pollTrackerRef.current;
    if (activeAsk || providerEnabled === false || status?.enabled === false) {
      resetObservedTracker(state);
      return;
    }
    if (status?.checking) {
      state.wasObservedChecking = true;
      return;
    }
    if (status && !status.checking && state.wasObservedChecking) {
      resetObservedTracker(state);
      invalidateProviderAfterCheck(qc, providerId);
    }
  }, [activeAsk, providerEnabled, providerId, qc, status]);

  async function requestCheck() {
    const reqId = ++reqIdRef.current;
    const preClickLastCheck = status?.last_check ?? null;
    const cachedChecks = qc.getQueryData<Page<ProviderCheckView>>(qk.provider(providerId, "checks"));
    const baselineCheckId = cachedChecks?.items[0]?.id ?? null;
    pollTrackerRef.current.errorCountAtSuccess = statusQuery.errorUpdateCount;
    pollTrackerRef.current.earlyPolls = 0;
    pollTrackerRef.current.lastEarlyAt = 0;
    resetObservedTracker(pollTrackerRef.current);
    setStoppedObservedKey(null);
    setError("");
    try {
      const res = await checkNow.mutateAsync(providerId);
      if (reqId !== reqIdRef.current) return;
      const result = parseCheckResult(res.result);
      setAsk({
        phase: result,
        origin: result,
        at: res.at ?? null,
        answered: readOrder(res),
        preClickLastCheck,
        baselineCheckId,
        anchoredLastCheck: undefined,
        sawRunning: result === "started",
      });
      notify(providerCheckNotification(res));
    } catch (e) {
      if (reqId !== reqIdRef.current) return;
      setAsk(null);
      setError(mapWriteError(e).message);
    }
  }

  function notifySourceEdited() {
    pollTrackerRef.current.errorCountAtSuccess = statusQuery.errorUpdateCount;
    pollTrackerRef.current.earlyPolls = 0;
    pollTrackerRef.current.lastEarlyAt = 0;
    setAsk((prev) => {
      if (!prev || prev.ended || prev.phase !== "scheduled") return prev;
      return {
        ...prev,
        earlyAllowed: true,
        answered: nextOrder(),
        anchoredLastCheck: maxIsoTime(prev.anchoredLastCheck, status?.last_check, prev.preClickLastCheck),
        sawRunning: false,
      };
    });
    void qc.invalidateQueries({ queryKey: qk.provider(providerId, "status") });
  }

  function retryStatus() {
    pollTrackerRef.current.errorCountAtSuccess = statusQuery.errorUpdateCount;
    pollTrackerRef.current.observedPolls = 0;
    pollTrackerRef.current.lastObservedAt = 0;
    setStoppedObservedKey(null);
    void statusQuery.refetch();
  }

  function dismiss() {
    reqIdRef.current += 1;
    setAsk(null);
    setError("");
  }

  return {
    statusQuery,
    ask: activeAsk,
    progress,
    error,
    pending: checkNow.isPending,
    observedPollStopped: isObservedPollStopped,
    requestCheck,
    notifySourceEdited,
    retryStatus,
    dismiss,
  };
}

function statusReadState(isPending: boolean, isError: boolean): StatusReadState {
  if (isPending) return "loading";
  if (isError) return "error";
  return "ready";
}

function providerStatusBadge(
  provider: FeedProviderDef,
  status: ProviderStatus | undefined,
  readState: StatusReadState,
  progress?: ProviderCheckProgress | null,
  pluginOff?: boolean,
): { label: ReactNode; tone: string } {
  if (provider.enabled === false) return { label: "Disabled", tone: "gray" };
  if (status?.checking || progress?.state === "checking") return { label: "Checking", tone: "blue" };
  if (status?.waiting) return pluginOff ? { label: "Plugin switched off", tone: "gray" } : { label: "Waiting for plugin", tone: "amber" };
  if (status?.failing_since) return { label: "Failing", tone: "red" };
  if (status?.paused_until) return { label: "Paused", tone: "amber" };
  if (!status) {
    return readState === "loading"
      ? { label: <Loading layout="text">Loading provider status…</Loading>, tone: "gray" }
      : { label: "Status unavailable", tone: "amber" };
  }
  return { label: "Enabled", tone: "green" };
}

function triggerSummary(provider: FeedProviderDef, queues: readonly SqsQueueDef[] | undefined): string {
  const trigger = provider.trigger;
  if (!trigger) return CHECK_TRIGGER.dynamic?.label ?? "Automatic";
  if (trigger.kind === "cron") return `Cron · ${escapeControl(trigger.cron)}`;
  if (trigger.kind === "sqs") return `SQS · ${escapeControl(nameIn(queues, trigger.queue))}`;
  return CHECK_TRIGGER.dynamic?.label ?? "Automatic";
}

export function hasUnescapedStar(match: string): boolean {
  let escaped = false;
  for (const ch of match) {
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === "*") return true;
  }
  return false;
}

function changedSourceFields(source: SourceDraft, next: SourceDraft): Set<string> {
  const changedKeys = new Set<string>();
  for (const key of new Set([...Object.keys(source.config ?? {}), ...Object.keys(next.config ?? {})])) {
    if (source.config?.[key as keyof typeof source.config] !== next.config?.[key as keyof typeof next.config]) {
      changedKeys.add(`config.${key}`);
    }
  }
  if (source.misp?.types !== next.misp?.types) changedKeys.add("config.types");
  const [plugin, nextPlugin] = [source.plugin ?? {}, next.plugin ?? {}];
  for (const key of new Set([...Object.keys(plugin), ...Object.keys(nextPlugin)])) {
    // A plugin can refuse the settings as a whole too.
    if (plugin[key] !== nextPlugin[key]) changedKeys.add(`config.${key}`).add("config");
  }
  if (source.proxy !== next.proxy) changedKeys.add("proxy");
  if (source.trust_store !== next.trust_store) changedKeys.add("trust_store");
  return changedKeys;
}

/** Before Core has said which modules it has, the built-in ones. */
function moduleOptions(modules: readonly Pick<ModuleInfo, "id" | "name" | "plugin" | "waiting">[] | undefined) {
  const builtIn = ["http", "github", "gitlab", "emerging_threats", "alphamountain_threat_1000", "misp"].map((id) => ({ id, plugin: false }));
  const usable = modules?.length ? modules.filter((m) => !m.waiting) : builtIn;
  return moduleChoices(usable);
}

/** What became of a new provider whose form was open when the session ended. */
function InterruptedDraftNotes({
  save,
  child,
}: Readonly<{ save: ReturnType<typeof useSaveEntity>["status"] | undefined; child: boolean }>) {
  return (
    <>
      {save === "pending" && (
        <Note title="Checking the earlier save">Wait for the result before trying again.</Note>
      )}
      {save === "success" && (
        <Note title="Provider already created">
          The earlier save succeeded. Close this draft and open the saved provider to make further changes.
        </Note>
      )}
      {save === "error" && (
        <Note severity="warning" title="Provider save not confirmed">
          Check the provider list before trying again.
        </Note>
      )}
      {child && (
        <Note severity="warning" title="Provider draft restored">
          Your session ended while another form was open. Check for a saved item before creating it again.
          Re-enter any unsaved secret value.
        </Note>
      )}
    </>
  );
}

function isNewProviderDirty(name: string, module: string, source: SourceDraft, trigger: TriggerDraft): boolean {
  if (name !== "" || module !== "http" || source.pendingAuthScheme) return true;
  return isSourceDraftDirty(source) || isTriggerDraftDirty(undefined, trigger);
}

/** `proxies`: undefined until they are read, when nothing can be said of the chosen one. */
function newProviderErrors(
  name: string,
  start: Pick<FeedProviderDef, "module" | "config">,
  source: SourceDraft,
  trigger: TriggerDraft,
  proxies: ReturnType<typeof useEntities<"proxies">>["data"],
  schema: unknown,
): Record<string, string> {
  return {
    ...validateProviderSourceDraft(start.module, start, source, {
      schema,
      requireFields: true,
      proxies,
      proxiesConfirmed: proxies !== undefined,
    }),
    ...validateTriggerDraft(undefined, trigger, { requireQueue: true }),
    ...(name ? {} : { name: "Enter a provider name." }),
  };
}

/** Whether the account that starts a save is still the one signed in when it ends. */
function workspaceCheck(): () => boolean {
  const mark = session.mark();
  const account = session.view();
  return () => {
    if (!session.stillSignedIn(mark)) return false;
    if (session.isCurrent(mark)) return true;
    const current = session.view();
    return Boolean(account) && current?.user === account?.user && current?.provider === account?.provider;
  };
}

const newProviderLabels = (suspended: boolean, restores: boolean) => ({
  label: suspended ? "Checking provider draft…" : "New provider",
  submit: restores ? "Restore preset" : "Create provider",
});

/** Keeps the draft of a new provider while the session is over, and says what was going on when it ended. */
function useInterruptedDraft({
  dirty,
  saving,
  nested,
  closeNested,
}: Readonly<{ dirty: boolean; saving: boolean; nested: boolean; closeNested: () => void }>) {
  const { sessionState, identityQuery } = useLiveSession();
  const active = useShellOverlay();
  const [expiredIdentityRead, setExpiredIdentityRead] = useState<number | null>(null);
  const [interruptedChild, setInterruptedChild] = useState(false);
  const [interruptedSave, setInterruptedSave] = useState(false);

  // The shell remounts on account change and explicit logout. On expiry keep only the
  // parent fields. The cached identity can still describe the previous dataset until
  // the signed-in refresh finishes. A replacement unmounts this panel.
  if (sessionState === "expired" && (dirty || nested || interruptedChild)) {
    if (saving && !interruptedSave) setInterruptedSave(true);
    if (expiredIdentityRead !== identityQuery.dataUpdatedAt) setExpiredIdentityRead(identityQuery.dataUpdatedAt);
    if (nested) {
      setInterruptedChild(true);
      closeNested();
    }
  }
  const verified = active && identityQuery.isSuccess && !identityQuery.isFetching && expiredIdentityRead !== identityQuery.dataUpdatedAt;
  const suspended = expiredIdentityRead !== null && !verified;
  if (!suspended && expiredIdentityRead !== null) setExpiredIdentityRead(null);

  const unverified = suspended && active && identityQuery.isError;
  return {
    suspended,
    unverified,
    save: interruptedSave,
    child: interruptedChild,
    forgetSave: () => setInterruptedSave(false),
    forget: () => {
      setInterruptedChild(false);
      setInterruptedSave(false);
    },
  };
}

function CreateProviderPanel({
  go,
  onInstalled,
}: Readonly<{ go: Go; onInstalled: (outcome: PresetInstallOutcome) => void }>) {
  const { notify, identityQuery } = useLiveSession();
  const modulesQuery = useDownloadModules();
  const queuesQuery = useEntities("sqs-queues");
  const proxiesQuery = useEntities("proxies");
  const saveProvider = useSaveEntity("feed-providers");

  const [generatedId, setGeneratedId] = useState(generateEntityId);
  const [name, setName] = useState("");
  const [moduleId, setModuleId] = useState("http");
  const [source, setSource] = useState<SourceDraft>({});
  const [triggerDraft, setTriggerDraft] = useState<TriggerDraft>({});
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);

  const preset = useFeedPreset("provider", (outcome) => {
    onInstalled(outcome);
    if (outcome.installed.provider) go("providers", outcome.installed.provider);
  });

  const dirty = preset.chosen !== undefined || isNewProviderDirty(name, moduleId, source, triggerDraft);
  const interrupted = useInterruptedDraft({
    dirty,
    saving: saveProvider.isPending,
    nested: nestedReq !== null,
    closeNested: () => setNestedReq(null),
  });
  const { suspended, unverified } = interrupted;

  const queues = queuesQuery.data ?? [];
  const module = modulesQuery.data?.find((m) => m.id === moduleId);
  const schema = formSchema(module);
  const { shown, stored } = startConfig(moduleId, module, SHOWN_WITHOUT_VALUE[moduleId]);
  const start = { module: moduleId, config: shown };
  const edits = withKnownEdits(source, schema);

  function clearFieldErrors(predicate: (key: string) => boolean) {
    setFieldErrors((prev) => {
      const remaining = Object.entries(prev).filter(([key]) => !predicate(key));
      return remaining.length === Object.keys(prev).length ? prev : Object.fromEntries(remaining);
    });
  }

  async function handleCreate() {
    if (preset.chosen) return preset.install(preset.chosen);
    const trimmedName = name.trim();
    const errs = newProviderErrors(trimmedName, start, edits, triggerDraft, proxiesQuery.isSuccess ? proxiesQuery.data : undefined, schema);
    if (Object.keys(errs).length > 0) {
      setFieldErrors(errs);
      throw new Error(Object.values(errs)[0] ?? "Fix the highlighted settings.");
    }
    const trigger = buildProviderTrigger(undefined, triggerDraft);
    const config = module?.plugin ? { ...stored, ...untouchedSwitches(module.config_schema, edits.plugin ?? {}) } : stored;
    const sameWorkspace = workspaceCheck();
    interrupted.forgetSave();

    try {
      await saveProvider.mutateAsync({
        body: applySource({ id: generatedId, name: trimmedName, module: moduleId, enabled: true, trigger, ...(Object.keys(config).length > 0 || module?.plugin ? { config } : {}) }, edits),
      });
      if (!sameWorkspace()) return;
      notify(`Created provider ${trimmedName}`);
      go("providers", generatedId);
    } catch (e) {
      if (!sameWorkspace()) return;
      const feedback = mapWriteError(e);
      if (Object.keys(feedback.fields).length > 0) {
        setFieldErrors(feedback.fields);
      }
      throw new Error(feedback.message, { cause: e });
    }
  }

  const panel = (
    <PanelAction
      route={useCreateRoute()}
      {...newProviderLabels(suspended, preset.restores)}
      icon={<Plus size={15} />}
      title="New feed provider"
      submitDisabled={(!preset.chosen && (!name.trim() || modulesQuery.isPending)) || (interrupted.save && !saveProvider.isError)}
      unsaved={dirty}
      suspended={suspended}
      onOpenChange={(open) => {
        if (open) return;
        preset.clear();
        setGeneratedId(generateEntityId());
        setName("");
        setModuleId("http");
        setSource({});
        setTriggerDraft({});
        setFieldErrors({});
        setNestedReq(null);
        interrupted.forget();
      }}
      apply={handleCreate}
    >
      <InterruptedDraftNotes save={interrupted.save ? saveProvider.status : undefined} child={interrupted.child} />
      {preset.field}
      {!preset.chosen && (
        <>
          <Field label="Name" error={fieldErrors.name}>
            <input
              value={name}
              maxLength={100}
              onChange={(e) => {
                setName(e.target.value);
                clearFieldErrors((k) => k === "name");
              }}
              placeholder="My feed source"
            />
          </Field>
          <Field label="Module" help="Where the files come from: a web address, a GitHub or GitLab repository, a MISP server, one of the built-in sources, or a plugin that somebody uploaded.">
            <Choice
              label="Module"
              value={moduleId}
              options={moduleOptions(modulesQuery.data)}
              onChange={(next) => {
                setModuleId(next);
                setSource({});
                setFieldErrors({});
              }}
            />
          </Field>
          <ProviderSource
            provider={start}
            draft={source}
            fieldErrors={fieldErrors}
            onOpenNested={setNestedReq}
            onChange={(next) => {
              const changed = changedSourceFields(source, next);
              setSource(next);
              clearFieldErrors((k) => [...changed].some((key) => k === key || (key !== "config" && k.startsWith(key + "."))));
            }}
          />
          <ProviderTriggerEditor
            saved={undefined}
            draft={triggerDraft}
            queues={queues}
            onOpenNested={setNestedReq}
            onChange={(next) => {
              setTriggerDraft(next);
              clearFieldErrors((k) => k === "trigger" || k.startsWith("trigger."));
            }}
            fieldErrors={fieldErrors}
            showKindSwitchNotice={false}
          />
        </>
      )}
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </PanelAction>
  );
  return (
    <>
      {panel}
      {unverified && (
        <ReadErrorNote
          title="Could not verify Core data for the provider draft"
          error={identityQuery.error}
          onRetry={() => void identityQuery.refetch()}
        />
      )}
    </>
  );
}

type ProviderStateFilter = "all" | "enabled" | "disabled" | "review";

function asProviderStateFilter(value: string | undefined): ProviderStateFilter {
  if (value === "enabled" || value === "disabled" || value === "review") return value;
  return "all";
}

export function LiveProvidersPage({
  selectedId,
  rowLink,
  filters,
  onRouteChange,
  go,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  filters?: LiveFilters;
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }) => void;
  go: Go;
}>) {
  const providersQuery = useEntities("feed-providers");
  const statusesQuery = useProviderStatuses();
  const modules = new Map(useDownloadModules().data?.map((m) => [m.id, m]));
  const queues = useEntities("sqs-queues").data;
  const { notify, datasetReplaced } = useLiveSession();
  const [presetOutcome, setPresetOutcome] = useState<PresetInstallOutcome | null>(null);
  const stateFilter = asProviderStateFilter(filters?.state);

  const providers = providersQuery.data ?? [];
  const statusesLoaded = statusesQuery.data !== undefined;
  const listStatusState = statusReadState(statusesQuery.isPending, statusesQuery.isError);
  const statuses = useMemo(
    () => new Map((statusesQuery.data ?? []).map((s) => [s.provider, s])),
    [statusesQuery.data],
  );
  const totalPendingReview = providers.reduce(
    (sum, p) => sum + (statuses.get(p.id ?? "")?.pending_review ?? 0),
    0,
  );
  const reviewBlocked = stateFilter === "review" && !statusesLoaded;

  const visible = reviewBlocked
    ? []
    : providers.filter((p) => {
        if (stateFilter === "enabled" && p.enabled === false) return false;
        if (stateFilter === "disabled" && p.enabled !== false) return false;
        return stateFilter !== "review" || (statuses.get(p.id ?? "")?.pending_review ?? 0) > 0;
      });

  const awaitingStatuses = reviewBlocked && statusesQuery.isPending;
  let emptyMessage = providers.length > 0 ? "No matching feed providers." : "No feed providers configured.";
  if (reviewBlocked) emptyMessage = "Provider statuses could not be loaded. Retry above to filter by review state.";

  const list = sortedList(
    visible,
    [
      { column: "name", name: "Provider", value: (p) => p.name || p.id },
      { column: "module", name: "Module", className: "col-secondary", value: (p) => moduleLabel(p.module ?? "", modules.get(p.module ?? "")?.plugin, modules.get(p.module ?? "")?.name) },
      { column: "status", name: "Status", className: "col-status", value: (p) => stateValue(providerStatusBadge(p, statuses.get(p.id ?? ""), listStatusState, undefined, modules.get(p.module ?? "")?.off)) },
      { column: "schedule", name: "Schedule", className: "col-secondary", value: (p) => triggerSummary(p, queues) },
      { column: "feeds", name: "Feeds", className: "col-secondary", value: (p) => statuses.get(p.id ?? "")?.feeds.length, desc: true },
      { column: "check", name: "Last check", className: "col-time", value: (p) => timeValue(statuses.get(p.id ?? "")?.last_check), desc: true },
    ],
    { filters, onRouteChange },
  );

  return (
    <ListPage
      label="Feed providers"
      className="providers"
      actions={
        !datasetReplaced && (
          <CreateProviderPanel
            go={go}
            onInstalled={(outcome) => {
              setPresetOutcome(outcome);
              notify(presetInstallToastMessage(outcome));
            }}
          />
        )
      }
      tools={
        <ListFilters
          filters={filters}
          onChange={onRouteChange}
          items={[
            {
              kind: "status",
              param: "state",
              value: stateFilter,
              all: "all",
              options: [
                { value: "review", label: totalPendingReview > 0 ? `Needs review (${fmt(totalPendingReview)})` : "Needs review" },
                { value: "enabled", label: "Enabled" },
                { value: "disabled", label: "Disabled" },
              ],
            },
          ]}
        />
      }
      notes={
        <>
          <PageReadNote query={providersQuery} severity="critical" title="Could not load feed providers" />
          {!providersQuery.error && (
            <PageReadNote
              query={statusesQuery}
              title={statusesQuery.data ? "Could not refresh provider status" : "Could not load provider status"}
            />
          )}
          {presetOutcome && (
            <PresetInstallOutcomeBanner
              outcome={presetOutcome}
              go={go}
              onDismiss={() => setPresetOutcome(null)}
            />
          )}
        </>
      }
      columns={list.columns}
      query={{
        isPending: providersQuery.isPending || (!providersQuery.error && awaitingStatuses),
        error: providersQuery.error,
      }}
      loading={providersQuery.isPending ? "Loading feed providers…" : "Loading provider statuses…"}
      empty={visible.length === 0 && emptyMessage}
      count={`Showing ${fmt(visible.length)} of ${fmt(providers.length)} ${providers.length === 1 ? "provider" : "providers"}`}
    >
      {list.rows.map((p) => {
        const id = p.id ?? "";
        const st = statuses.get(id);
        const badge = providerStatusBadge(p, st, listStatusState, undefined, modules.get(p.module ?? "")?.off);
        const pendingCount = st?.pending_review ?? 0;
        const skippedCount = skippedTotal(st?.skipped);
        return (
          <ListRow
            key={id}
            selected={selectedId === id}
            link={rowLink(id)}
            icon={FolderGit2}
            name={escapeControl(p.name || id)}
          >
            <td className="col-secondary">{escapeControl(moduleLabel(p.module ?? "—", modules.get(p.module ?? "")?.plugin, modules.get(p.module ?? "")?.name))}</td>
            <td>
              <State tone={badge.tone}>{badge.label}</State>
            </td>
            <td className="col-secondary">{triggerSummary(p, queues)}</td>
            <td className="col-secondary">
              {st ? fmt(st.feeds.length) : "—"}
              {pendingCount > 0 && (
                <div>
                  <State tone="blue">{fmt(pendingCount)} to review</State>
                </div>
              )}
              {skippedCount > 0 && (
                <div className="under">{fmt(skippedCount)} skipped</div>
              )}
            </td>
            <td>{st?.last_check ? relativeTime(st.last_check, undefined, { inline: true }) : "—"}</td>
          </ListRow>
        );
      })}
    </ListPage>
  );
}

function skippedBannerTitle(skippedCount: number, hitLimitCount: number): string {
  if (hitLimitCount > 0) {
    return `${fmt(hitLimitCount)} selected ${hitLimitCount === 1 ? "file" : "files"} skipped due to feed limits`;
  }
  return `${fmt(skippedCount)} selected ${skippedCount === 1 ? "file" : "files"} waiting for feeds`;
}

const CHECKING_ORIGIN_BODY: Record<ProviderCheckResult, string> = {
  started: "Checking this provider for new files and updates now.",
  queued: "The queued check is running now.",
  scheduled: "The scheduled check is running now.",
};

function renderProviderCheckNote(
  ask: ProviderCheckAsk,
  progress: ProviderCheckProgress,
  checks: readonly ProviderCheckView[],
  dismissButton: ReactNode,
): ReactNode {
  if (progress.state === "scheduled") {
    const scheduledAt = validIso(progress.at);
    return (
      <Note title="Check scheduled" action={dismissButton}>
        {scheduledAt ? (
          <p>
            Scheduled for {timestamp(scheduledAt)}. Core waits for the minimum interval or provider cooldown before
            starting the check.
          </p>
        ) : (
          <p>Scheduled to run once the minimum interval or provider cooldown ends.</p>
        )}
      </Note>
    );
  }
  if (progress.state === "queued") {
    return (
      <Note title="Check queued">
        <p>A check is already running. Another check is queued to run when it finishes.</p>
      </Note>
    );
  }
  if (progress.state === "checking") {
    return (
      <Note title="Check in progress">
        <p>{CHECKING_ORIGIN_BODY[progress.origin]}</p>
      </Note>
    );
  }
  const matched = matchedProviderCheck(ask, checks, progress.settledLastCheck);
  const failed = matched ? !matched.ok : progress.state === "failed";
  if (failed) {
    const refusal = archiveRefusalLabel(matched?.archive_refusal);
    const detail = matched?.error ? escapeControl(matched.error) : "The provider check failed.";
    return (
      <Note severity="critical" title="Check failed" action={dismissButton}>
        <p>
          {refusal && (
            <>
              <State tone="red">{refusal}</State>{" "}
            </>
          )}
          {detail}
        </p>
      </Note>
    );
  }
  return (
    <Note title="Check finished" action={dismissButton}>
      <p>The provider check completed.</p>
    </Note>
  );
}

function ProviderCheckStatusNote({
  ask,
  progress,
  checks,
  onDismiss,
}: Readonly<{
  ask: ProviderCheckAsk;
  progress: ProviderCheckProgress;
  checks: readonly ProviderCheckView[];
  onDismiss: () => void;
}>) {
  const dismissButton = (
    <button type="button" className="text-link" onClick={onDismiss}>
      Dismiss
    </button>
  );

  return (
    <output style={{ display: "block" }} aria-label="Provider check status">
      {renderProviderCheckNote(ask, progress, checks, dismissButton)}
    </output>
  );
}

function formatStatusTimestamp(
  status: ProviderStatus | undefined,
  value: string | null | undefined,
  readState: StatusReadState,
): ReactNode {
  if (!status) return statusPlaceholder(readState);
  return value ? timestamp(value) : "—";
}

function formatStatusRelative(
  status: ProviderStatus | undefined,
  value: string | null | undefined,
  readState: StatusReadState,
): ReactNode {
  if (!status) return statusPlaceholder(readState);
  return value ? relativeTime(value) : "—";
}

function PartialListingNotice({ status }: Readonly<{ status: ProviderStatus | undefined }>) {
  if (!status || (!status.listing_incomplete && status.listing?.whole !== false)) {
    return null;
  }
  const message = status.listing_incomplete
    ? "The last file listing was truncated or incomplete. Some remote files may not appear until a complete check succeeds."
    : `Showing ${fmt(status.listing?.files ?? 0)} matching files; this provider limited the listing to selected patterns.`;
  return (
    <Note severity="warning" title="Partial file listing">
      <p>{message}</p>
    </Note>
  );
}

/** While the checks read the preset's backup: where, since when, and why not the first source. */
function BackupSourceNotice({ backup }: Readonly<{ backup: ProviderStatus["backup"] }>) {
  if (!backup) return null;
  return (
    <Note severity="warning" title="Lists come from the backup source">
      <p>
        Picket reads the same lists from {escapeControl(backup.location)} since {timestamp(backup.since)}. It goes back to
        the first source once that works. There is nothing to do.
      </p>
      {backup.first_error && (
        <p className="under">
          First source{backup.first_tried && <>, tried {relativeTime(backup.first_tried)}</>}: {escapeControl(backup.first_error)}
        </p>
      )}
    </Note>
  );
}

function ProviderSqsSection({
  sqs,
  queues,
  go,
}: Readonly<{
  sqs: SqsSubscription;
  queues: readonly SqsQueueDef[];
  go: Go;
}>) {
  const queueDef = queues.find((q) => q.id === sqs.queue);
  const queueLabel = escapeControl(queueDef?.name || sqs.queue);
  const qStatus = sqs.queue_status ?? undefined;
  const activity = qStatus ? describeQueueActivity(qStatus, false) : null;

  return (
    <Section title="SQS notifications">
      <LinkRow
        go={go}
        page="queues"
        id={sqs.queue}
        label={queueLabel}
        meta={activity ? activity.badgeLabel : "Missing queue"}
      />
      {!qStatus && (
        <Note severity="warning" title="Subscribed SQS queue not found">
          <p>Core has no SQS queue with id {escapeControl(sqs.queue)}. Select a valid queue in Settings.</p>
        </Note>
      )}
      {activity?.skippedReason && (
        <Note severity="warning" title="SQS polling skipped">
          <p>{escapeControl(activity.skippedReason)}</p>
        </Note>
      )}
      {activity && !activity.skippedReason && activity.activeFailure && (
        <Note severity={qStatus?.alert ? "critical" : "warning"} title={activity.activeFailure.label}>
          <p>{activity.activeFailure.description}</p>
          {activity.lastError && <p className="under">{escapeControl(activity.lastError)}</p>}
        </Note>
      )}
      <FactList
        rows={[
          ...(activity
            ? [{ label: "Queue polling", value: <State tone={activity.badgeTone}>{activity.activityLabel}</State> }]
            : []),
          { label: "Last nudge", value: sqs.last_nudge_at ? relativeTime(sqs.last_nudge_at) : "None yet" },
          ...(sqs.last_nudge_message
            ? [{ label: "Last nudge message", value: <code>{escapeControl(sqs.last_nudge_message)}</code> }]
            : []),
        ]}
      />
    </Section>
  );
}

function statusPlaceholder(readState: StatusReadState): ReactNode {
  return readState === "loading" ? <Loading layout="text">Loading…</Loading> : "Unavailable";
}

function whyUncheckable(provider: FeedProviderDef, status: ProviderStatus | undefined, pluginOff: boolean | undefined): string | undefined {
  if (provider.enabled === false) return "Enable this provider in Settings to check it.";
  if (status?.waiting) return `This provider can be checked when its plugin is ${pluginOff ? "switched on" : "back"}.`;
  return undefined;
}

function ProviderOverviewTab({
  provider,
  status,
  pendingReview,
  check,
  queues,
  go,
  onOpenFiles,
  onOpenReview,
}: Readonly<{
  provider: FeedProviderDef & { id: string };
  status: ProviderStatus | undefined;
  pendingReview: readonly PendingFeed[];
  check: ReturnType<typeof useProviderCheck>;
  queues: readonly SqsQueueDef[];
  go: Go;
  onOpenFiles: () => void;
  onOpenReview: () => void;
}>) {
  const checksQuery = useProviderChecks(provider.id);
  const openAlerts = useOpenAlerts().data;
  const feedsQuery = useEntities("feeds");

  const { statusQuery } = check;
  const readState = statusReadState(statusQuery.isPending, statusQuery.isError);
  const module = useDownloadModules().data?.find((m) => m.id === provider.module);
  const badge = providerStatusBadge(provider, status, readState, check.progress, module?.off);
  const ownedFeeds = (feedsQuery.data ?? []).filter((f) => f.provider === provider.id);
  const feedPage = useListPage(ownedFeeds, "feeds");
  const feedCount = feedsQuery.data
    ? fmt(ownedFeeds.length)
    : statusPlaceholder(statusReadState(feedsQuery.isPending, feedsQuery.isError));
  const checks = checksQuery.data?.items ?? [];
  const skipped = status?.skipped;
  const skippedCount = skippedTotal(skipped);
  const hitLimitCount = skippedLimitTotal(skipped);
  const reopenedCount = pendingReview.filter((p) => p.reopened).length;
  const missingStatusText = statusPlaceholder(readState);
  const uncheckable = whyUncheckable(provider, status, module?.off);
  const moduleText = escapeControl(moduleLabel(provider.module ?? "—", module?.plugin, module?.name));
  const pluginLink = go.link("plugins", provider.module ?? "");

  return (
    <>
      <Identity icon={<FolderGit2 size={22} />} title={escapeControl(provider.name || provider.id)}>
        <State tone={badge.tone}>{badge.label}</State>
        <span>
          {" "}
          · {module?.plugin ? <a className="text-link" {...pluginLink}>{moduleText}</a> : moduleText}
        </span>
      </Identity>

      {statusQuery.isError && (
        <div role="alert">
          <ReadErrorNote
            title={status ? "Could not refresh provider status" : "Could not load provider status"}
            error={statusQuery.error}
            onRetry={check.retryStatus}
          />
        </div>
      )}

      {status?.waiting && (
        <WaitsForPlugin reason={status.waiting} plugin={{ module: provider.module, name: module?.name, off: module?.off }} link={pluginLink} />
      )}

      {check.error && (
        <div role="alert">
          <Note
            severity="warning"
            title="Could not start check"
            action={
              <button type="button" className="text-link" onClick={check.dismiss}>
                Dismiss
              </button>
            }
          >
            <p>{check.error}</p>
          </Note>
        </div>
      )}

      {check.ask && check.progress && (
        <ProviderCheckStatusNote
          ask={check.ask}
          progress={check.progress}
          checks={checks}
          onDismiss={check.dismiss}
        />
      )}

      {!check.ask && status?.checking && (
        <Note
          title="Check in progress"
          action={
            check.observedPollStopped ? (
              <button type="button" className="text-link" onClick={check.retryStatus}>
                Refresh
              </button>
            ) : undefined
          }
        >
          <p>
            {check.observedPollStopped
              ? "A check is still running. Refresh to check again."
              : "Checking this provider for new files and updates now."}
          </p>
        </Note>
      )}

      {badge.label === "Failing" && status && (
        <FailedCheckNote
          failed={status.last_check}
          error={lastFailure(checks[0], status.last_check)}
          lastOk={status.last_ok}
          kept={status.feeds.length > 0 ? "Its feeds keep the records they have." : undefined}
          alert={failedCheckAlert(openAlerts, provider.id)}
          go={go}
        />
      )}
      <PartialListingNotice status={status} />
      <BackupSourceNotice backup={status?.backup} />

      {status?.paused_until && (
        <Note severity="warning" title="Provider paused">
          <p>Cooldown active until {timestamp(status.paused_until)}.</p>
        </Note>
      )}

      {pendingReview.length > 0 && (
        <Note
          title={`${fmt(pendingReview.length)} discovered ${pendingReview.length === 1 ? "feed awaits" : "feeds await"} review`}
          action={<HeaderLink label="Review in Files" onClick={onOpenReview} />}
        >
          <p>
            Enabled feeds outside any bundle wait for review
            {reopenedCount > 0 ? ` (${fmt(reopenedCount)} reopened)` : ""}. Keep them, assign bundles, disable, or
            delete them in Files.
          </p>
        </Note>
      )}

      {skipped && skippedCount > 0 && (
        <Note
          severity={hitLimitCount > 0 ? "warning" : undefined}
          title={skippedBannerTitle(skippedCount, hitLimitCount)}
          action={<HeaderLink label="View skipped files" onClick={onOpenFiles} />}
        >
          <p>{skippedSummaryParts(skipped).join("; ")}.</p>
          {hitLimitCount > 0 && (
            <p className="under">
              Remove unused feeds or raise the per-provider cap in Settings, then check this provider again.
            </p>
          )}
        </Note>
      )}

      <QuickActions>
        {uncheckable ? (
          <UnavailableAction reason={uncheckable}>
            <RefreshCw /> Check now
          </UnavailableAction>
        ) : (
          <ActionHint
            hint={
              status?.checking
                ? "A check is already running. Request another check to run when it finishes."
                : "Check this provider for new files and updates now."
            }
          >
            <button
              type="button"
              className="action secondary"
              disabled={check.pending}
              onClick={() => void check.requestCheck()}
            >
              <RefreshCw /> Check now
            </button>
          </ActionHint>
        )}
      </QuickActions>

      <Section title="Status">
        <FactList
          rows={[
            { label: "Schedule", value: triggerSummary(provider, queues) },
            { label: "Next check", value: formatStatusTimestamp(status, status?.next_check, readState) },
            { label: "Last check", value: formatStatusRelative(status, status?.last_check, readState) },
            { label: "Feeds", value: feedCount },
            ...(pendingReview.length > 0 ? [{ label: "Pending review", value: fmt(pendingReview.length) }] : []),
            ...(skippedCount > 0 ? [{ label: "Skipped files", value: fmt(skippedCount) }] : []),
            { label: "24h failures", value: status ? fmt(status.failures_24h) : missingStatusText },
          ]}
        />
      </Section>

      {status?.sqs && <ProviderSqsSection sqs={status.sqs} queues={queues} go={go} />}

      <Section title="Feeds from this provider">
        {feedsQuery.isPending && <Loading>Loading feeds from this provider…</Loading>}
        {feedsQuery.isError && !feedsQuery.data && (
          <ReadErrorNote title="Could not load feeds" error={feedsQuery.error} inCard onRetry={() => void feedsQuery.refetch()} />
        )}
        {feedsQuery.isSuccess && ownedFeeds.length === 0 && (
          <p className="muted">No feeds created yet. Open the Files tab to browse and add files.</p>
        )}
        {feedPage.items.map((f) => (
          <LinkRow
            key={f.id}
            go={go}
            page="feeds"
            id={f.id ?? ""}
            label={escapeControl(f.name || f.id || "")}
            meta={feedFormatLabel(f.format)}
            disabled={f.enabled === false}
          />
        ))}
        {feedPage.pager}
      </Section>

      <ProviderCheckHistorySection providerId={provider.id} />
    </>
  );
}

function fileAutoFormat(file: ProviderFile): FeedFormat | null {
  if (file.confirmed_format && FEED_FORMATS.includes(file.confirmed_format as FeedFormat)) {
    return file.confirmed_format as FeedFormat;
  }
  if (
    file.detect_outcome === "detected" &&
    file.detected_format &&
    FEED_FORMATS.includes(file.detected_format as FeedFormat)
  ) {
    return file.detected_format as FeedFormat;
  }
  return null;
}

/** The format a file without a feed is added with: the one chosen here, else the detected one. */
function addedFormat(file: ProviderFile, chosen: ReadonlyMap<string, FeedFormat>): FeedFormat | null {
  return chosen.get(file.file) ?? fileAutoFormat(file);
}

/** What is known of a file's format. Nothing for one that wasn't probed yet. */
function fileFormatText(file: ProviderFile): string {
  if (file.confirmed_format) return feedFormatLabel(file.confirmed_format);
  if (file.detect_outcome === "detected" && file.detected_format) {
    return `${feedFormatLabel(file.detected_format)} (detected)`;
  }
  if (file.detect_outcome === "ambiguous") {
    const cands = file.detect_candidates.map(feedFormatLabel).join(" / ");
    return cands ? `Ambiguous (${cands})` : "Ambiguous";
  }
  if (file.detect_outcome === "empty") return "Empty (manual format required)";
  if (file.detect_outcome === "unrecognized") return "Unrecognized (manual format required)";
  if (file.detect_outcome === "unsupported") return `Not supported: ${escapeControl(file.detect_error ?? "")}`;
  if (file.detect_outcome === "error") return "Probe error";
  return "";
}

function describeFeedTemplateObject(obj: Record<string, unknown>): string[] {
  const parts: string[] = [];
  if (typeof obj.format === "string") parts.push(`format: ${feedFormatLabel(obj.format)}`);
  for (const [key, label] of [
    ["name", "name"],
    ["category", "category"],
  ] as const) {
    const val = obj[key];
    if (typeof val === "string" && val.trim()) parts.push(`${label}: ${escapeControl(val)}`);
  }
  for (const [key, label] of [
    ["modes", "custom modes"],
    ["update_gates", "custom update gates"],
    ["rule_policy", "custom rule policy"],
  ] as const) {
    if (obj[key] && typeof obj[key] === "object") parts.push(label);
  }
  if (parts.length === 0 && Object.keys(obj).length > 0) parts.push("custom feed settings");
  return parts;
}

function describeFileTemplate(
  entry: NonNullable<FeedProviderDef["files"]>[number],
): string | null {
  const raw = entry.feed;
  const parts =
    raw && typeof raw === "object" && !Array.isArray(raw)
      ? describeFeedTemplateObject(raw as Record<string, unknown>)
      : [];
  if (typeof entry.default_category === "string" && entry.default_category.trim()) {
    parts.push(`default category: ${escapeControl(entry.default_category)}`);
  }
  return parts.length > 0 ? parts.join(", ") : null;
}

function fileStateLabel(file: ProviderFile, pending?: PendingFeed): { label: string; tone: string } {
  if (pending) return pending.reopened ? { label: "Reopened", tone: "amber" } : { label: "Pending review", tone: "blue" };
  if (file.feed) return { label: "Feed", tone: "green" };
  if (file.excluded) return { label: "Excluded", tone: "gray" };
  if (file.no_feed === "provider_cap") return { label: "Provider cap", tone: "amber" };
  if (file.no_feed === "install_limit") return { label: "Install limit", tone: "amber" };
  if (file.no_feed === "pending") return { label: "Pending", tone: "blue" };
  if (file.selected) return { label: "Selected", tone: "blue" };
  return { label: "Available", tone: "gray" };
}

type FileBatchAction = "add" | "ignore" | "unignore" | "remove";

/** What the selected files can have done to them together, the likeliest last. */
function batchActions(chosen: readonly ProviderFile[]): FileBatchAction[] {
  if (chosen.length === 0) return [];
  if (chosen.every((f) => f.feed)) return ["remove", "add"];
  if (chosen.some((f) => f.feed)) return ["add"];
  // A pattern that excludes a file is removed in Settings; only the file's own exclusion can go here.
  const ownExclusion = chosen.some((f) => f.excluded_by.some((pat) => !hasUnescapedStar(pat)));
  return [
    ...(ownExclusion ? (["unignore"] as const) : []),
    ...(chosen.some((f) => !f.excluded) ? (["ignore"] as const) : []),
    "add",
  ];
}

function batchActionLabel(action: FileBatchAction, chosen: readonly ProviderFile[]): string {
  if (action === "ignore") return "Ignore";
  if (action === "unignore") return "Stop ignoring";
  if (action === "remove") return chosen.length === 1 ? "Remove feed" : "Remove feeds";
  if (chosen.every((f) => f.feed)) return "Add to bundle";
  return chosen.length === 1 ? "Add as feed" : "Add as feeds";
}

function RemoveFeedsNote({
  removable,
  feeds,
  affectedBundles,
}: Readonly<{
  removable: readonly ProviderFile[];
  feeds: readonly FeedDef[];
  affectedBundles: readonly BundleDef[];
}>) {
  const profilesQuery = useEntities("profiles", { enabled: affectedBundles.length > 0 });
  const affectedProfiles = profilesWithBundles(profilesQuery.data ?? [], affectedBundles);
  const names = removable
    .map((f) => {
      const found = feeds.find((item) => item.id === f.feed);
      return escapeControl(found?.name || f.feed || f.file);
    })
    .join(", ");
  const profileNoun = affectedProfiles.length === 1 ? "profile" : "profiles";
  let profileSuffix = "";
  if (profilesQuery.isError) profileSuffix = " Could not check affected profiles.";
  else if (profilesQuery.data) profileSuffix = ` Affects ${fmt(affectedProfiles.length)} ${profileNoun}.`;
  const bundleSuffix =
    affectedBundles.length > 0
      ? ` Affected bundles: ${affectedBundles.map((b) => escapeControl(b.name || b.id || "")).join(", ")}.${profileSuffix}`
      : "";
  const feedNoun = removable.length === 1 ? "feed" : "feeds";
  const filePronoun = removable.length === 1 ? "its file" : "their files";
  return (
    <Note severity="warning" title="This removes active feeds">
      <p>
        Remove {fmt(removable.length)} {feedNoun} ({names}) and exclude {filePronoun} from future discovery.
        {bundleSuffix}
      </p>
    </Note>
  );
}

const SOURCE_CONFLICT_NOTICE =
  "This provider's source changed elsewhere, so nothing was applied. The file list has been refreshed — review the current files and try again.";

const SOURCE_REFRESHED_NOTICE =
  "This provider's source changed, so your previous file selections and drafts were cleared.";

function isSourceChangedError(e: unknown): boolean {
  return e instanceof ApiError && e.status === 409 && e.code === "source_changed";
}

function extractUnknownFiles(e: unknown, body: ApplyFilesRequest): string[] {
  if (!(e instanceof ApiError) || e.status !== 422) return [];
  const found = new Set<string>();
  for (const issue of e.issues) {
    if (issue.code !== "unknown_file" || !issue.field) continue;
    const addMatch = /^add\[(\d+)\]$/.exec(issue.field);
    if (addMatch) {
      const file = body.add?.[Number(addMatch[1])]?.file;
      if (file) found.add(file);
      continue;
    }
    const ignoreMatch = /^ignore\[(\d+)\]$/.exec(issue.field);
    if (ignoreMatch) {
      const file = body.ignore?.[Number(ignoreMatch[1])];
      if (file) found.add(file);
    }
  }
  return Array.from(found);
}

/** The preview of the format a file would be added with: what core made of the file when probed. */
function filePreview(file: ProviderFile, format: FeedFormat | null) {
  return format ? file.previews.find((p) => p.format === format) : undefined;
}

/** The format options a batch sets instead of what each new feed starts with. */
interface BatchFormatOptions {
  domains_as?: DomainsAs;
  bare_ips?: BareIps;
}

/** What a line that is only a name matches; `*.name` leaves out the name itself unless subdomains are covered. */
function bareNameExample(line: string, domainsAs: DomainsAs): string {
  const name = escapeControl(line.replace(/^\*\./, ""));
  if (domainsAs === "subdomains") return `${name} and www.${name} match`;
  return line.startsWith("*.") ? `www.${name} matches, ${name} does not` : `${name} matches, www.${name} does not`;
}

/** What a file has that counts in DNS only if the feed is set to. */
function unblockedRows({ parse, format_options }: FormatPreview): { label: string; value: string }[] {
  const rows = [];
  for (const [option, rules] of [["all_as_dns", "$all, $document and $popup rules"], ["important_all_as_dns", "$all, $document and $popup rules with $important"]] as const) {
    const value = allRulesText(parse.all_rules, option, format_options);
    if (value) rows.push({ label: `${rules} applied in ${format_options[option] ? "DNS too" : "browsers only"}`, value });
  }
  const invalid = parse.warnings?.InvalidPunycode;
  if (invalid) rows.push({ label: "Invalid xn-- names skipped", value: fmt(invalid) });
  return rows;
}

function FilePreviewFacts({
  preview,
  chosen,
}: Readonly<{ preview: FormatPreview; chosen: BatchFormatOptions }>) {
  const { parse } = preview;
  const has = formatOptionKeys(preview.format);
  const bare = parse.bare_names;
  const domainsAs = chosen.domains_as ?? preview.format_options.domains_as ?? "exact";
  const bareIps = chosen.bare_ips ?? preview.format_options.bare_ips ?? "keep";
  const example = bare?.samples?.[0];
  const rows: { label: string; value: string }[] = [
    { label: "Reads as", value: `${feedFormatLabel(preview.format)} · ${fmt(parse.rule_lines ?? 0)} rule lines` },
  ];
  if (has.includes("domains_as")) {
    rows.push({
      label: DOMAINS_AS[domainsAs]?.label ?? domainsAs,
      value: bare ? bareNamesText(bare) : "No lines that are only a name",
    });
    if (example) {
      rows.push({ label: "For example", value: bareNameExample(example, domainsAs) });
    }
  }
  if (has.includes("bare_ips") && parse.bare_ips) {
    rows.push({
      label: "Lines with only an address",
      value: `${fmt(parse.bare_ips)} ${bareIps === "ignore" ? "ignored" : "blocked"}`,
    });
  }
  rows.push(...unblockedRows(preview));
  if (parse.errors) rows.push({ label: "Unreadable lines", value: fmt(parse.errors) });
  return <FactList rows={rows} />;
}

function ProviderFileActions({
  chosen,
  missingFiles,
  feeds,
  bundles,
  formatOptions,
  manualFormats,
  onManualFormatChange,
  formatChoices,
  onFormatChoicesChange,
  targetBundle,
  onTargetBundleChange,
  error,
  busy,
  writesBlocked,
  settingsDirty,
  onRemoveFile,
  onRemoveMissing,
  onClear,
  onApply,
  onRun,
}: Readonly<{
  chosen: readonly ProviderFile[];
  missingFiles: ReadonlySet<string>;
  feeds: readonly FeedDef[];
  bundles: readonly BundleDef[];
  formatOptions: readonly { value: string; label: string }[];
  manualFormats: ReadonlyMap<string, FeedFormat>;
  onManualFormatChange: (file: string, fmt: FeedFormat) => void;
  formatChoices: BatchFormatOptions;
  onFormatChoicesChange: (next: BatchFormatOptions) => void;
  targetBundle: string;
  onTargetBundleChange: (id: string) => void;
  error: string;
  busy: boolean;
  writesBlocked: boolean;
  settingsDirty: boolean;
  onRemoveFile: (file: string) => void;
  onRemoveMissing: () => void;
  onClear: () => void;
  /** Fails with what to say about it. */
  onApply: (action: FileBatchAction) => Promise<void>;
  /** For an action without a panel or dialog, which has nowhere of its own to show an error. */
  onRun: (action: FileBatchAction) => void;
}>) {
  const removable = chosen.filter((f) => Boolean(f.feed));
  const missingChosen = chosen.filter((f) => missingFiles.has(f.file));
  // Without a detected format one has to be chosen; a file several formats read can take another.
  const offersFormat = chosen.filter(
    (f) => !f.feed && !missingFiles.has(f.file) && (!fileAutoFormat(f) || f.detect_candidates.length > 1),
  );
  const unresolved = offersFormat.some((f) => !addedFormat(f, manualFormats));

  const resolvedFormatFor = (f: ProviderFile): FeedFormat | null => {
    if (f.feed) return feeds.find((item) => item.id === f.feed)?.format ?? null;
    return addedFormat(f, manualFormats);
  };
  const compatibleBundles = bundles.filter(
    (b) => !b.trial_profile && chosen.every((f) => bundleAcceptsFormat(b.purpose, resolvedFormatFor(f))),
  );
  const validBundle =
    targetBundle && compatibleBundles.some((b) => b.id === targetBundle) ? targetBundle : "";
  const affectedBundles = bundles.filter((b) =>
    (b.feeds ?? []).some((m) => removable.some((f) => f.feed === m.feed)),
  );

  const allFeeds = removable.length === chosen.length;
  const added = chosen.filter((f) => !f.feed && !missingFiles.has(f.file));
  const offers = (option: keyof BatchFormatOptions) =>
    added.some((f) => {
      const format = resolvedFormatFor(f);
      return format !== null && formatOptionKeys(format).includes(option);
    });

  const blocked = writesBlocked || busy;
  const feedsWord = chosen.length === 1 ? "feed" : "feeds";
  const missing = missingChosen.length > 0 && (
    <Note
      severity="warning"
      title="Selected files no longer in listing"
      action={
        <button type="button" className="text-link" onClick={onRemoveMissing}>
          Remove unavailable ({fmt(missingChosen.length)})
        </button>
      }
    >
      <p>
        {fmt(missingChosen.length)} selected {missingChosen.length === 1 ? "file is" : "files are"} no longer in this
        provider&apos;s listing. Remove {missingChosen.length === 1 ? "it" : "them"} from your selection to go on with
        the others.
      </p>
    </Note>
  );

  function renderAdd() {
    const label = batchActionLabel("add", chosen);
    return (
      <PanelAction
        key="add"
        primary
        label={label}
        title={allFeeds ? label : `Add ${fmt(chosen.length)} ${feedsWord}`}
        submit={allFeeds ? label : `Add ${fmt(chosen.length)} ${feedsWord}`}
        submitDisabled={blocked || unresolved || missingChosen.length > 0 || (allFeeds && !validBundle)}
        apply={() => onApply("add")}
      >
        {missing}
        <ul className="chosen-files" aria-label="Files to add">
          {chosen.map((f) => (
            <li key={f.file}>
              <span>
                <code>{escapeControl(f.file)}</code>
                {missingFiles.has(f.file) && (
                  <>
                    {" "}
                    <State tone="amber">Not in listing</State>
                  </>
                )}
              </span>
              <button
                type="button"
                className="text-link"
                aria-label={`Unselect ${f.file}`}
                onClick={() => onRemoveFile(f.file)}
              >
                Unselect
              </button>
            </li>
          ))}
        </ul>
        {offersFormat.map((f) => (
            <div key={f.file} className="field">
              <span>
                {escapeControl(f.file)} · <small>{fileFormatText(f) || "Not probed"}</small>
              </span>
              <Choice
                label={`Format for ${f.file}`}
                inherited="Choose format…"
                options={formatOptions}
                value={addedFormat(f, manualFormats) ?? ""}
                onChange={(val) => onManualFormatChange(f.file, val as FeedFormat)}
              />
            </div>
          ))}
        {offers("domains_as") && (
          <Field label="Domain matching" help={FIELD_HELP.domainsAs}>
            <Choice
              label="Domain matching for new feeds"
              value={formatChoices.domains_as ?? ""}
              options={[
                { value: "", label: "As suggested for each file" },
                ...(["exact", "subdomains"] as const).map((v) => ({ value: v, label: DOMAINS_AS[v]?.label ?? v })),
              ]}
              onChange={(v) => onFormatChoicesChange({ ...formatChoices, domains_as: (v || undefined) as DomainsAs | undefined })}
            />
          </Field>
        )}
        {offers("bare_ips") && (
          <Field label="Lines with only an address" help="What a line with only an address or a range does: block connections to it, or nothing.">
            <Choice
              label="Lines with only an address in new feeds"
              value={formatChoices.bare_ips ?? ""}
              options={[
                { value: "", label: "As suggested for each file" },
                ...(["keep", "ignore"] as const).map((v) => ({ value: v, label: BARE_IPS[v]?.label ?? v })),
              ]}
              onChange={(v) => onFormatChoicesChange({ ...formatChoices, bare_ips: (v || undefined) as BareIps | undefined })}
            />
          </Field>
        )}
        {added.map((f) => {
          const preview = filePreview(f, resolvedFormatFor(f));
          return (
            preview && (
              <section key={f.file} aria-label={`Preview of ${f.file}`}>
                <strong>
                  <code>{escapeControl(f.file)}</code>
                </strong>
                <FilePreviewFacts preview={preview} chosen={formatChoices} />
                {preview.parse.nothing_for_dns && <NothingForDnsNote />}
                <IncludedFilesNote includes={preview.parse.includes} />
              </section>
            )
          );
        })}
        {!unresolved && (
          <Field label="Bundle">
            <Choice
              label="Target bundle"
              value={validBundle}
              onChange={onTargetBundleChange}
              options={[
                { value: "", label: allFeeds ? "Choose a bundle…" : "No bundle" },
                ...compatibleBundles.map((b) => ({ value: b.id ?? "", label: escapeControl(b.name || b.id || "") })),
              ]}
            />
          </Field>
        )}
      </PanelAction>
    );
  }

  function renderAction(next: FileBatchAction) {
    if (settingsDirty) {
      return (
        <UnavailableAction key={next} reason="Save or cancel your changes in Settings first.">
          {batchActionLabel(next, chosen)}
        </UnavailableAction>
      );
    }
    if (next === "add") return renderAdd();
    if (next === "remove") {
      return (
        <Action
          key={next}
          danger
          label={batchActionLabel(next, chosen)}
          title={`Remove ${fmt(chosen.length)} ${feedsWord}?`}
          submit={batchActionLabel(next, chosen)}
          submitDisabled={blocked}
          apply={() => onApply("remove")}
        >
          <RemoveFeedsNote removable={removable} feeds={feeds} affectedBundles={affectedBundles} />
        </Action>
      );
    }
    return (
      <button
        key={next}
        type="button"
        className="action secondary"
        // Core refuses to ignore a file it no longer lists.
        disabled={blocked || (next === "ignore" && missingChosen.length > 0)}
        onClick={() => onRun(next)}
      >
        {batchActionLabel(next, chosen)}
      </button>
    );
  }

  return (
    <fieldset className="file-actions" aria-label="Selected files">
      {missing}
      {error && <Note severity="warning">{error}</Note>}
      <div className="file-actions-bar">
        <span>
          {fmt(chosen.length)} selected
          <button type="button" className="text-link" disabled={busy} onClick={onClear}>
            Clear
          </button>
        </span>
        {batchActions(chosen).map(renderAction)}
      </div>
    </fieldset>
  );
}

function buildApplyFilesBody(
  chosen: readonly ProviderFile[],
  action: FileBatchAction,
  { manualFormats, formatChoices, targetBundle }: Pick<ProviderFilesState, "manualFormats" | "formatChoices" | "targetBundle">,
  bundles: readonly BundleDef[],
  feeds: readonly FeedDef[],
  sourceVersion?: string | null,
): ApplyFilesRequest {
  const sourceField = sourceVersion ? { source_version: sourceVersion } : {};
  if (action === "ignore") return { ...sourceField, ignore: chosen.map((f) => f.file) };
  if (action === "unignore") return { ...sourceField, unignore: chosen.map((f) => f.file) };
  if (action === "remove") {
    return { ...sourceField, remove: chosen.map((f) => f.feed).filter((fid): fid is string => Boolean(fid)) };
  }
  const resolvedFmt = (f: ProviderFile): FeedFormat | null => {
    if (f.feed) return feeds.find((item) => item.id === f.feed)?.format ?? null;
    return addedFormat(f, manualFormats);
  };
  const bundleObj = bundles.find((b) => b.id === targetBundle);
  const bundleCompatible =
    Boolean(bundleObj) && chosen.every((f) => bundleAcceptsFormat(bundleObj?.purpose, resolvedFmt(f)));
  const adds: ApplyFileAdd[] = chosen.map((f) => {
    // Omit `format` for files that already have a feed so Core keeps the feed's saved format and template.
    const fmtVal = f.feed ? null : resolvedFmt(f);
    // What is left as suggested is core's to fill in.
    const picked = Object.entries(formatChoices).filter(
      ([option, value]) => fmtVal && value && formatOptionKeys(fmtVal).includes(option as keyof BatchFormatOptions),
    );
    return {
      file: f.file,
      ...(fmtVal ? { format: fmtVal } : {}),
      ...(picked.length > 0 ? { feed: { format_options: Object.fromEntries(picked) } } : {}),
      ...(bundleCompatible && targetBundle ? { bundles: [targetBundle] } : {}),
    };
  });
  return { ...sourceField, add: adds };
}

function ProviderSkippedFilesSection({
  providerId,
  statusSkipped,
}: Readonly<{
  providerId: string;
  statusSkipped: SkippedCounts;
}>) {
  const [cursorStack, setCursorStack] = useState<string[]>([]);
  const cursor = cursorStack.at(-1);
  const skippedQuery = useProviderSkipped(providerId, {
    limit: SKIPPED_PAGE_LIMIT,
    ...(cursor ? { cursor } : {}),
  });

  const counts = skippedQuery.data?.counts ?? statusSkipped;
  const summaryParts = skippedSummaryParts(counts);
  const items = skippedQuery.data?.items ?? [];

  return (
    <Section title="Skipped files">
      {summaryParts.length > 0 && (
        <Note severity={skippedLimitTotal(counts) > 0 ? "warning" : undefined}>
          <p>{summaryParts.join("; ")}.</p>
        </Note>
      )}
      {skippedQuery.error && (
        <ReadErrorNote title="Could not load skipped files" error={skippedQuery.error} inCard={!skippedQuery.data} onRetry={() => void skippedQuery.refetch()} />
      )}
      {skippedQuery.isPending && <Loading>Loading skipped files…</Loading>}
      {(items.length > 0 || cursorStack.length > 0) && (
        <div className="check-history">
          {items.length > 0 && (
            <ol>
              {items.map((item) => {
                const reason = skippedReasonBadge(item.reason);
                return (
                  <li key={item.file}>
                    <div className="row">
                      <code>{escapeControl(item.file)}</code>
                      <State tone={reason.tone}>{reason.label}</State>
                    </div>
                  </li>
                );
              })}
            </ol>
          )}
          <CursorPagination
            noun="skipped files"
            stack={cursorStack}
            nextCursor={skippedQuery.data?.next_cursor}
            onChange={setCursorStack}
          />
        </div>
      )}
    </Section>
  );
}

const FILE_STATUS_FILTERS = ["all", "feed", "available", "excluded", "pending_review", "skipped"] as const;

interface ProviderFilesState {
  sourceVersion: string | null;
  /** The pages gone through, and the listing that they are of: another search or filter starts on the first. */
  pages: { of: string; stack: string[] };
  // Retain full ProviderFile records across pages and tab switches so selections validate and
  // submit cleanly.
  selectedMap: Map<string, ProviderFile>;
  missingFiles: Set<string>;
  manualFormats: Map<string, FeedFormat>;
  formatChoices: BatchFormatOptions;
  targetBundle: string;
  batchError: string;
  sourceNotice: string;
  probeNotice: string;
  review: DiscoveryReviewState;
}

function initialProviderFilesState(sourceVersion: string | null = null, sourceNotice = ""): ProviderFilesState {
  return {
    sourceVersion,
    pages: { of: "", stack: [] },
    selectedMap: new Map(),
    missingFiles: new Set(),
    manualFormats: new Map(),
    formatChoices: {},
    targetBundle: "",
    batchError: "",
    sourceNotice,
    probeNotice: "",
    review: initialDiscoveryReviewState(),
  };
}

function hasSourceBoundFilesDrafts(state: ProviderFilesState): boolean {
  return (
    state.selectedMap.size > 0 ||
    state.manualFormats.size > 0 ||
    state.review.selected.size > 0
  );
}

function isUnprobedFile(file: ProviderFile): boolean {
  return !file.detect_outcome || file.detect_outcome === "error";
}

function selectProbeTargets(
  hasSelection: boolean,
  chosen: readonly ProviderFile[],
  unprobedChosen: readonly ProviderFile[],
  items: readonly ProviderFile[],
): { rawTargets: string[]; probingUnprobed: boolean } {
  if (!hasSelection) {
    return {
      rawTargets: items.filter(isUnprobedFile).map((i) => i.file),
      probingUnprobed: true,
    };
  }
  if (chosen.length === 0) {
    return { rawTargets: [], probingUnprobed: false };
  }
  if (unprobedChosen.length > 0) {
    return {
      rawTargets: unprobedChosen.map((f) => f.file),
      probingUnprobed: true,
    };
  }
  return {
    rawTargets: chosen.map((f) => f.file),
    probingUnprobed: false,
  };
}

function formatProbeLimitNotice(
  probedCount: number,
  totalCount: number,
  remaining: number,
  probingUnprobed: boolean,
): string {
  if (remaining <= 0) return "";
  if (probingUnprobed) {
    return `Probed ${fmt(probedCount)} of ${fmt(totalCount)} files (maximum ${MAX_PROBE_BATCH} per request). ${fmt(remaining)} remaining — click Probe formats again to continue.`;
  }
  return `Probed the first ${fmt(probedCount)} of ${fmt(totalCount)} selected files (maximum ${MAX_PROBE_BATCH} per request). Select up to ${MAX_PROBE_BATCH} files at a time to re-probe the rest.`;
}

function probeButtonLabel(pending: boolean, poolCount: number): string {
  if (pending) return "Probing…";
  if (poolCount > MAX_PROBE_BATCH) return `Probe formats (${MAX_PROBE_BATCH} of ${fmt(poolCount)})`;
  return "Probe formats";
}

function ProviderFilesTab({
  provider,
  status,
  statusError,
  onRetryStatus,
  discoveries,
  discoveriesPending,
  discoveriesError,
  onRetryDiscoveries,
  feeds,
  bundles,
  listsFilesCapability,
  formatOptions,
  filesState,
  onFilesStateChange,
  settingsDirty,
  onOpenSettings,
  onSourceConflict,
  go,
}: Readonly<{
  provider: FeedProviderDef & { id: string };
  status: ProviderStatus | undefined;
  statusError: unknown;
  onRetryStatus: () => void;
  discoveries: Discoveries | undefined;
  discoveriesPending: boolean;
  discoveriesError: unknown;
  onRetryDiscoveries: () => void;
  feeds: readonly FeedDef[];
  bundles: readonly BundleDef[];
  listsFilesCapability: ListsFilesCapability;
  formatOptions: readonly { value: string; label: string }[];
  filesState: ProviderFilesState;
  onFilesStateChange: Dispatch<SetStateAction<ProviderFilesState>>;
  settingsDirty: boolean;
  onOpenSettings: () => void;
  onSourceConflict: () => void;
  go: Go;
}>) {
  const qc = useQueryClient();
  const { notify } = useLiveSession();
  const reconciledPairRef = useRef<string | null>(null);

  const {
    sourceVersion,
    pages,
    selectedMap,
    missingFiles,
    manualFormats,
    formatChoices,
    targetBundle,
    batchError,
    sourceNotice,
    probeNotice,
    review,
  } = filesState;
  const [search, setSearch] = useView("find");
  const [chosenStatus, setStatusFilter] = useView("status");
  const statusFilter = FILE_STATUS_FILTERS.find((f) => f === chosenStatus) ?? "all";

  const pendingReview = useMemo(() => discoveries?.pending ?? [], [discoveries?.pending]);
  const pendingByFeedId = useMemo(
    () => new Map(pendingReview.map((item) => [item.feed, item])),
    [pendingReview],
  );

  const probeFiles = useProbeProviderFiles();
  const applyFiles = useApplyProviderFiles();

  const grid = useRef<HTMLDivElement>(null);
  const trimmed = search.trim();
  const listed = `${statusFilter} ${trimmed}`;
  const cursorStack = pages.of === listed ? pages.stack : [];
  const cursor = cursorStack.at(-1);
  const listingQuery = useProviderListing(provider.id, {
    ...(trimmed ? { q: trimmed } : {}),
    ...(statusFilter === "all" ? {} : { status: statusFilter }),
    ...(cursor ? { cursor } : {}),
    limit: LISTING_PAGE_LIMIT,
  });

  const listingSourceVersion = listingQuery.data?.source_version ?? null;
  const statusSourceVersion = status?.source_version ?? null;
  const sourceReconciling = Boolean(
    listingSourceVersion && statusSourceVersion && listingSourceVersion !== statusSourceVersion,
  );
  const activeSourceVersion = sourceReconciling ? null : (listingSourceVersion ?? statusSourceVersion);
  const boundSourceVersion = sourceVersion ?? activeSourceVersion;
  const writesBlocked = settingsDirty || sourceReconciling;

  useEffect(() => {
    if (!sourceReconciling) {
      reconciledPairRef.current = null;
      return;
    }
    const pair = `${statusSourceVersion}:${listingSourceVersion}`;
    if (reconciledPairRef.current === pair) return;
    reconciledPairRef.current = pair;
    void qc.invalidateQueries({ queryKey: qk.provider(provider.id, "listing") });
    void qc.invalidateQueries({ queryKey: qk.provider(provider.id, "status") });
  }, [listingSourceVersion, provider.id, qc, sourceReconciling, statusSourceVersion]);

  const items = useMemo(() => listingQuery.data?.items ?? [], [listingQuery.data?.items]);
  const where = cursorStack.length > 0 ? "on this page " : "";
  let emptyText = "No files discovered yet. Run Check now to fetch the listing.";
  if (trimmed) emptyText = "No matching files.";
  else if (statusFilter !== "all") emptyText = `No files ${where}match the selected status filter.`;
  const tickedCount = items.filter((f) => selectedMap.has(f.file)).length;
  const liveByPath = useMemo(() => new Map(items.map((f) => [f.file, f])), [items]);
  const chosen = useMemo(
    () => Array.from(selectedMap.values(), (saved) => liveByPath.get(saved.file) ?? saved),
    [selectedMap, liveByPath],
  );

  const canDetectMissingFromPage =
    !listingQuery.isPending &&
    !listingQuery.isError &&
    !sourceReconciling &&
    listingQuery.data.listing?.whole === true &&
    statusFilter === "all" &&
    cursorStack.length === 0 &&
    !listingQuery.data.next_cursor;

  const effectiveMissingFiles = useMemo(() => {
    const out = new Set<string>();
    const qLower = trimmed.toLowerCase();
    for (const f of chosen) {
      if (liveByPath.has(f.file)) continue;
      if (missingFiles.has(f.file)) {
        out.add(f.file);
        continue;
      }
      if (
        canDetectMissingFromPage &&
        !f.feed &&
        (qLower === "" || f.file.toLowerCase().includes(qLower))
      ) {
        out.add(f.file);
      }
    }
    return out;
  }, [chosen, liveByPath, missingFiles, canDetectMissingFromPage, trimmed]);

  const chosenAvailableForProbe = useMemo(
    () => chosen.filter((f) => !effectiveMissingFiles.has(f.file)),
    [chosen, effectiveMissingFiles],
  );
  const unprobedChosen = useMemo(() => chosenAvailableForProbe.filter(isUnprobedFile), [chosenAvailableForProbe]);
  const { rawTargets: probeRawTargets, probingUnprobed } = selectProbeTargets(
    chosen.length > 0,
    chosenAvailableForProbe,
    unprobedChosen,
    items,
  );
  const probePoolCount = probeRawTargets.length;

  function patchFiles(partial: Partial<ProviderFilesState>) {
    onFilesStateChange((prev) => ({ ...prev, ...partial }));
  }

  function sourceVersionForNextSelection(
    prev: ProviderFilesState,
    nextSelected: ReadonlyMap<string, ProviderFile>,
  ): string | null {
    if (nextSelected.size > 0) return prev.sourceVersion ?? activeSourceVersion;
    return prev.review.selected.size > 0 ? prev.sourceVersion : null;
  }

  function tickFiles(files: readonly ProviderFile[], on: boolean) {
    onFilesStateChange((prev) => {
      const next = new Map(prev.selectedMap);
      const nextMissing = new Set(prev.missingFiles);
      for (const file of files) {
        if (on) next.set(file.file, file);
        else next.delete(file.file);
        nextMissing.delete(file.file);
      }
      return {
        ...prev,
        formatChoices: next.size > 0 ? prev.formatChoices : {},
        sourceVersion: sourceVersionForNextSelection(prev, next),
        selectedMap: next,
        missingFiles: nextMissing,
        batchError: "",
        sourceNotice: "",
        probeNotice: "",
      };
    });
  }

  const toggleFile = (file: ProviderFile) => tickFiles([file], !selectedMap.has(file.file));
  const toggleShown = () => tickFiles(items, tickedCount < items.length);

  function dropSelected(paths: Iterable<string>) {
    onFilesStateChange((prev) => {
      const nextMap = new Map(prev.selectedMap);
      const nextManual = new Map(prev.manualFormats);
      const nextMissing = new Set(prev.missingFiles);
      for (const path of paths) {
        nextMap.delete(path);
        nextManual.delete(path);
        nextMissing.delete(path);
      }
      return {
        ...prev,
        formatChoices: nextMap.size > 0 ? prev.formatChoices : {},
        manualFormats: nextManual,
        sourceVersion: sourceVersionForNextSelection(prev, nextMap),
        selectedMap: nextMap,
        missingFiles: nextMissing,
        batchError: "",
        probeNotice: "",
      };
    });
  }

  async function handleProbeSelected() {
    if (writesBlocked) return;
    const targets = probeRawTargets.slice(0, MAX_PROBE_BATCH);
    const remaining = probeRawTargets.length - targets.length;
    if (targets.length === 0) return;
    patchFiles({ batchError: "", probeNotice: "" });
    try {
      const probes = await probeFiles.mutateAsync({
        id: provider.id,
        files: targets,
        ...(boundSourceVersion ? { source_version: boundSourceVersion } : {}),
      });
      const byFile = new Map(probes.map((p) => [p.file, p]));
      const nextNotice = formatProbeLimitNotice(
        targets.length,
        probeRawTargets.length,
        remaining,
        probingUnprobed,
      );
      const failed = probes.filter((p) => p.outcome === "error");
      let nextError = "";
      if (failed.length > 0) {
        const preview = failed
          .slice(0, 5)
          .map((p) => `${p.file}: ${p.error ?? "probe error"}`)
          .join("; ");
        const extra = failed.length > 5 ? ` (+${fmt(failed.length - 5)} more)` : "";
        nextError = `${fmt(failed.length)} of ${fmt(probes.length)} files failed probing — ${preview}${extra}.`;
      } else {
        notify(`Probed ${fmt(probes.length)} ${probes.length === 1 ? "file" : "files"}`);
      }
      onFilesStateChange((prev) => {
        let changed = false;
        const nextMap = new Map(prev.selectedMap);
        // What was chosen for a file was chosen for what it was before.
        const nextManual = new Map(prev.manualFormats);
        for (const path of byFile.keys()) nextManual.delete(path);
        for (const [path, file] of prev.selectedMap) {
          const p = byFile.get(path);
          if (!p) continue;
          changed = true;
          nextMap.set(path, {
            ...file,
            detect_outcome: p.outcome,
            detect_error: p.error ?? null,
            detected_format: p.detected_format ?? null,
            detect_candidates: p.candidates,
            previews: p.previews,
          });
        }
        return {
          ...prev,
          selectedMap: changed ? nextMap : prev.selectedMap,
          manualFormats: nextManual,
          probeNotice: nextNotice,
          batchError: nextError,
        };
      });
    } catch (e) {
      if (isSourceChangedError(e)) {
        onSourceConflict();
        return;
      }
      patchFiles({ batchError: mapWriteError(e).message });
    }
  }

  /** Fails with what to say about it, for the panel or dialog it was started from. */
  async function applyBatch(action: FileBatchAction) {
    if (writesBlocked || chosen.length === 0) return;
    patchFiles({ batchError: "" });
    const body = buildApplyFilesBody(
      chosen,
      action,
      { manualFormats, formatChoices, targetBundle },
      bundles,
      feeds,
      boundSourceVersion,
    );
    try {
      await applyFiles.mutateAsync({ id: provider.id, body });
      notify(`Updated ${fmt(chosen.length)} ${chosen.length === 1 ? "file" : "files"}`);
      // A file ticked while the apply ran stays ticked, with what was chosen for it.
      dropSelected(chosen.map((f) => f.file));
      onFilesStateChange((prev) =>
        prev.selectedMap.size > 0 ? prev : { ...prev, targetBundle: "", manualFormats: new Map() },
      );
    } catch (e) {
      if (isSourceChangedError(e)) {
        onSourceConflict();
        return;
      }
      const unknownPaths = extractUnknownFiles(e, body);
      if (unknownPaths.length > 0) {
        onFilesStateChange((prev) => {
          const nextMissing = new Set(prev.missingFiles);
          for (const path of unknownPaths) nextMissing.add(path);
          return { ...prev, missingFiles: nextMissing };
        });
        void qc.invalidateQueries({ queryKey: qk.provider(provider.id, "listing") });
      }
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  const skippedInfo = status?.skipped ?? discoveries?.skipped;
  const skippedCount = skippedTotal(skippedInfo);
  const hasSkipped = skippedCount > 0;
  const showReviewSection =
    pendingReview.length > 0 || statusFilter === "pending_review" || Boolean(discoveriesError);

  return (
    <div className="feed-records provider-files">
      {sourceNotice && (
        <Note
          severity="warning"
          title="Provider source changed"
          action={
            <button type="button" className="text-link" onClick={() => patchFiles({ sourceNotice: "" })}>
              Dismiss
            </button>
          }
        >
          <p>{sourceNotice}</p>
        </Note>
      )}
      {settingsDirty && (
        <Note
          severity="warning"
          title="Unsaved provider settings"
          action={<HeaderLink label="Go to Settings" onClick={onOpenSettings} />}
        >
          <p>
            Save or cancel your pending changes in Settings before applying file changes or reviewing discoveries, so
            writes do not target the wrong source.
          </p>
        </Note>
      )}
      {showReviewSection && (
        <ProviderDiscoveryReviewSection
          providerId={provider.id}
          pending={pendingReview}
          loading={discoveriesPending}
          error={discoveriesError}
          onRetry={onRetryDiscoveries}
          feeds={feeds}
          bundles={bundles}
          go={go}
          writesBlocked={writesBlocked}
          sourceVersion={boundSourceVersion}
          onSourceConflict={onSourceConflict}
          state={review}
          onStateChange={(updater) =>
            onFilesStateChange((prev) => ({
              ...prev,
              sourceVersion: prev.sourceVersion ?? activeSourceVersion,
              review: updater(prev.review),
            }))
          }
        />
      )}
      {hasSkipped && skippedInfo && (
        <ProviderSkippedFilesSection providerId={provider.id} statusSkipped={skippedInfo} />
      )}
      {listsFilesCapability === "loading" && (
        <Loading layout="text">Loading provider status and file-listing capability…</Loading>
      )}
      {listsFilesCapability === "error" && (
        <ReadErrorNote
          title="Could not load provider status"
          error={statusError}
          detail="Whether this provider lists its files could not be verified."
          onRetry={onRetryStatus}
        />
      )}
      <PartialListingNotice status={status} />
      {listsFilesCapability === "single" && (
        <Note title="Single-file provider">
          <p>This provider serves a single fixed file rather than a browsable file listing.</p>
        </Note>
      )}
      <div className="record-tools feed-record-tools">
        <ListSearch
          label="Search files"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <Choice
          small
          label="Filter file status"
          value={statusFilter}
          onChange={(v) => setStatusFilter(v === "all" ? "" : v)}
          options={[
            { value: "all", label: "All" },
            { value: "feed", label: "Feeds" },
            { value: "available", label: "Available" },
            { value: "excluded", label: "Excluded" },
            {
              value: "pending_review",
              label:
                pendingReview.length > 0 ? `Pending review (${fmt(pendingReview.length)})` : "Pending review",
            },
            {
              value: "skipped",
              label: skippedCount > 0 ? `Skipped (${fmt(skippedCount)})` : "Skipped",
            },
          ]}
        />
        {probePoolCount > 0 && (
          <button
            type="button"
            className="action secondary"
            disabled={writesBlocked || probeFiles.isPending}
            onClick={() => void handleProbeSelected()}
          >
            <ScanSearch size={15} /> {probeButtonLabel(probeFiles.isPending, probePoolCount)}
          </button>
        )}
      </div>

      {probeNotice && (
        <Note title="Probe batch limit">
          <p>{probeNotice}</p>
        </Note>
      )}
      {listingQuery.error && (
        <ReadErrorNote title="Could not load provider files" error={listingQuery.error} inCard={!listingQuery.data} onRetry={() => void listingQuery.refetch()} />
      )}
      {batchError && chosen.length === 0 && <Note severity="warning">{batchError}</Note>}

      <div className="grid-scroll" ref={grid}>
        <RecordTable
          label="Provider files"
          columns={["File", "Status"]}
          selection={{
            label: "Select all files shown",
            checked: items.length > 0 && tickedCount === items.length,
            some: tickedCount > 0,
            toggle: toggleShown,
          }}
        >
          {items.map((f) => {
            const st = fileStateLabel(f, f.feed ? pendingByFeedId.get(f.feed) : undefined);
            const format = fileFormatText(f);
            const leftOutBy = f.excluded && (f.excluded_by.filter(hasUnescapedStar).map(escapeControl).join(", ") || "name");
            return (
              <RecordRow
                key={f.file}
                selection={{ label: `Select ${f.file}`, checked: selectedMap.has(f.file), toggle: () => toggleFile(f) }}
                status={feeds.some((x) => x.id === f.feed && x.enabled === false) ? <DisabledMark /> : <State tone={st.tone}>{st.label}</State>}
              >
                <strong>{escapeControl(f.file)}</strong>
                {(f.feed || format) && (
                  <small>
                    {f.feed && (
                      <a className="text-link" {...go.link("feeds", f.feed)}>
                        {/* Many feeds are named after their file, which is said above. */}
                        {nameIn(feeds, f.feed) === f.file ? "Open feed" : escapeControl(nameIn(feeds, f.feed))}
                      </a>
                    )}
                    {f.feed && format && " · "}
                    {format}
                  </small>
                )}
                {leftOutBy && (
                  <small>
                    {f.feed ? "New feeds left out by" : "Left out by"} {leftOutBy}
                  </small>
                )}
              </RecordRow>
            );
          })}
        </RecordTable>
        {listingQuery.isPending && <Loading layout="list">Loading files…</Loading>}
        {!listingQuery.isPending && !listingQuery.error && items.length === 0 && (
          <p className="log-empty">{emptyText}</p>
        )}
      </div>

      <div className="files-foot">
        {chosen.length > 0 && (
          <ProviderFileActions
            chosen={chosen}
            missingFiles={effectiveMissingFiles}
            feeds={feeds}
            bundles={bundles}
            formatOptions={formatOptions}
            manualFormats={manualFormats}
            formatChoices={formatChoices}
            onFormatChoicesChange={(next) => patchFiles({ formatChoices: next, batchError: "" })}
            onManualFormatChange={(file, val) => {
              onFilesStateChange((prev) => {
                const next = new Map(prev.manualFormats);
                next.set(file, val);
                return { ...prev, manualFormats: next, batchError: "" };
              });
            }}
            targetBundle={targetBundle}
            onTargetBundleChange={(next) => patchFiles({ targetBundle: next })}
            error={batchError}
            busy={applyFiles.isPending}
            writesBlocked={writesBlocked}
            settingsDirty={settingsDirty}
            onRemoveFile={(path) => dropSelected([path])}
            onRemoveMissing={() => dropSelected(effectiveMissingFiles)}
            onClear={() =>
              onFilesStateChange((prev) => {
                const empty = new Map<string, ProviderFile>();
                return {
                  ...prev,
                  formatChoices: {},
                  sourceVersion: sourceVersionForNextSelection(prev, empty),
                  selectedMap: empty,
                  missingFiles: new Set(),
                  batchError: "",
                  probeNotice: "",
                };
              })
            }
            onApply={applyBatch}
            onRun={(next) => void applyBatch(next).catch((e: unknown) => patchFiles({ batchError: errorMessage(e) }))}
          />
        )}
        <CursorPagination
          noun="files"
          always
          stack={cursorStack}
          nextCursor={listingQuery.data?.next_cursor}
          shown={listingQuery.isSuccess ? items.length : undefined}
          pages={listingQuery.isSuccess ? Math.ceil(listingQuery.data.total / LISTING_PAGE_LIMIT) : undefined}
          onChange={(stack) => {
            patchFiles({ pages: { of: listed, stack } });
            grid.current?.scrollIntoView({ block: "start" });
          }}
        />
      </div>
    </div>
  );
}

interface ProviderSettingsDraft {
  source?: SourceDraft;
  name?: string;
  enabled?: boolean;
  trigger?: TriggerDraft;
  detached?: boolean;
  /** The patterns of the files that become feeds on their own, one on each line. */
  patterns?: string;
  /** The patterns of the files that never do, likewise. */
  leftOut?: string;
}

interface ProviderSettingsState {
  editSnapshot: {
    base: IntentBaseline<FeedProviderDef>;
    effective: FeedProviderDef;
  } | null;
  draft: ProviderSettingsDraft;
  saveError: string;
  serverErrors: Record<string, string>;
  conflict: IntentConflict<FeedProviderDef> | null;
}

function initialProviderSettingsState(): ProviderSettingsState {
  return {
    editSnapshot: null,
    draft: {},
    saveError: "",
    serverErrors: {},
    conflict: null,
  };
}

function asProviderDef(value: unknown, fallback: FeedProviderDef): FeedProviderDef {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    return value;
  }
  return fallback;
}

/** The entries of `files` that match by pattern. The others each name one file. */
function filePatterns(provider: FeedProviderDef) {
  return (provider.files ?? []).filter((f) => hasUnescapedStar(f.match));
}

/** The patterns in the text field, one on each line. */
function patternLines(text: string): string[] {
  return [...new Set(text.split("\n").map((line) => line.trim()).filter(Boolean))];
}

const patternText = (provider: FeedProviderDef) => filePatterns(provider).map((f) => f.match).join("\n");

/** The entries of `exclude` that leave files out by pattern, and those that each name one file. */
function exclusions(provider: FeedProviderDef) {
  const all = provider.exclude ?? [];
  return { patterns: all.filter(hasUnescapedStar), paths: all.filter((entry) => !hasUnescapedStar(entry)) };
}

const leftOutText = (provider: FeedProviderDef) => exclusions(provider).patterns.join("\n");

/** A pattern needs a wildcard: a single file is chosen by its name in the Files tab. */
function patternProblems({ patterns = "", leftOut = "" }: ProviderSettingsDraft): Record<string, string> {
  const problem = (example: string, todo: string) =>
    `Use * in every pattern for the part that varies, for example ${example}. To ${todo} one file, select it under Files.`;
  return {
    ...(patternLines(patterns).every(hasUnescapedStar) ? {} : { files: problem("lists/*.txt", "add") }),
    ...(patternLines(leftOut).every(hasUnescapedStar) ? {} : { exclude: problem("lists/old-*.txt", "leave out") }),
  };
}

/**
 * The provider's `files` with these patterns, and with the single files of `current`. A pattern keeps what it sets for new feeds, also when it was edited:
 * then it stands on the same line as before, with no line added or removed.
 */
function withFilePatterns(provider: FeedProviderDef, patterns: readonly string[], current = provider): NonNullable<FeedProviderDef["files"]> {
  const saved = filePatterns(provider);
  const next = patterns.map((match, i) => {
    const same = saved.find((f) => f.match === match);
    if (same) return same;
    const edited = patterns.length === saved.length ? saved[i] : undefined;
    return edited && !patterns.includes(edited.match) ? { ...edited, match } : { match };
  });
  return [...(current.files ?? []).filter((f) => !hasUnescapedStar(f.match)), ...next];
}

function isProviderDraftDirty(
  provider: FeedProviderDef,
  draft: ProviderSettingsDraft,
  triggerInherited = false,
): boolean {
  return (
    Boolean(draft.detached) ||
    (draft.name !== undefined && draft.name.trim() !== (provider.name ?? "").trim()) ||
    (draft.enabled !== undefined && draft.enabled !== (provider.enabled !== false)) ||
    (draft.patterns !== undefined && patternLines(draft.patterns).join("\n") !== patternText(provider)) ||
    (draft.leftOut !== undefined && patternLines(draft.leftOut).join("\n") !== leftOutText(provider)) ||
    isTriggerDraftDirty(provider.trigger, draft.trigger, triggerInherited) ||
    isSourceDraftDirty(draft.source)
  );
}

/** Whether this edit left a text other than the saved one. It may be a space or a new line at the end, which a save leaves out, but which more can follow. */
function typedText(provider: FeedProviderDef, prev: ProviderSettingsDraft, next: ProviderSettingsDraft): boolean {
  return (
    (next.name !== prev.name && next.name !== (provider.name ?? "")) ||
    (next.patterns !== prev.patterns && next.patterns !== patternText(provider)) ||
    (next.leftOut !== prev.leftOut && next.leftOut !== leftOutText(provider))
  );
}

function materializePresetLeaves(
  config: Record<string, unknown>,
  inheritedConfig: Record<string, unknown>,
  effectiveConfig: Record<string, unknown>,
  provenance: ResolvedView["provenance"] | undefined,
  resetSet: ReadonlySet<string>,
): Record<string, unknown> {
  let next = config;
  for (const [path, prov] of Object.entries(provenance ?? {})) {
    if (!path.startsWith("config.")) continue;
    const leaf = path.slice("config.".length);
    const topKey = keysOf(leaf)[0];
    if (!topKey) continue;
    const needsPresetLeaf = prov.source === "preset" || (resetSet.has(topKey) && prov.inherited_from === "preset");
    if (!needsPresetLeaf) continue;
    const val = at(inheritedConfig, leaf) ?? at(effectiveConfig, leaf);
    if (val !== undefined) next = put(next, leaf, structuredClone(val));
  }
  return next;
}

function applyDetachedTrigger(
  next: FeedProviderDef,
  inherited: FeedProviderDef,
  effective: FeedProviderDef,
  provenance: ResolvedView["provenance"] | undefined,
  resetTrigger: boolean,
) {
  const triggerProv = provenance?.trigger;
  if (triggerProv?.source === "preset" || (resetTrigger && triggerProv?.inherited_from === "preset")) {
    const presetTrigger = inherited.trigger ?? effective.trigger;
    if (presetTrigger !== undefined) next.trigger = structuredClone(presetTrigger);
  } else if (resetTrigger) {
    delete next.trigger;
  }
}

function buildDetachedProviderBase(opts: {
  stored: FeedProviderDef;
  inherited: FeedProviderDef;
  effective: FeedProviderDef;
  provenance: ResolvedView["provenance"] | undefined;
  presetProblem: string | null | undefined;
  resetConfig: readonly string[] | undefined;
  resetTrigger: boolean;
}): FeedProviderDef {
  const { stored, inherited, effective, provenance, presetProblem, resetConfig, resetTrigger } = opts;
  const hasPresetProvenance = Object.values(provenance ?? {}).some(
    (p) => p.source === "preset" || p.inherited_from === "preset",
  );
  const resetSet = new Set(resetConfig ?? []);
  if (presetProblem && !hasPresetProvenance) {
    const config = structuredClone(asRecord(effective.config));
    // A field reset before detaching still falls back to Core's default, as the form shows it.
    for (const key of resetSet) Reflect.deleteProperty(config, key);
    const next: FeedProviderDef = { ...stored, preset: null, config };
    // A schedule reset pending before detaching drops the trigger to Core's default, as the form says.
    if (resetTrigger) delete next.trigger;
    else if (effective.trigger !== undefined) next.trigger = structuredClone(effective.trigger);
    return next;
  }

  const kept = structuredClone(asRecord(stored.config));
  for (const key of resetSet) Reflect.deleteProperty(kept, key);
  const config = materializePresetLeaves(kept, asRecord(inherited.config), asRecord(effective.config), provenance, resetSet);

  const next: FeedProviderDef = { ...stored, preset: null, config };
  applyDetachedTrigger(next, inherited, effective, provenance, resetTrigger);
  return next;
}

function buildProviderSaveBody(opts: {
  baseStored: FeedProviderDef;
  liveInherited: FeedProviderDef;
  activeProvider: FeedProviderDef;
  resolved: ResolvedView;
  draft: ProviderSettingsDraft;
  triggerDirty: boolean;
  /** The newest version: its entries for single files stay, as they aren't edited here. */
  current: FeedProviderDef;
}): FeedProviderDef {
  const { baseStored, liveInherited, activeProvider, resolved, draft, triggerDirty, current } = opts;
  const saveTarget = draft.detached
    ? buildDetachedProviderBase({
        stored: baseStored,
        inherited: liveInherited,
        effective: activeProvider,
        provenance: resolved.provenance,
        presetProblem: resolved.preset_problem,
        resetConfig: draft.source?.resetConfig,
        resetTrigger: Boolean(draft.trigger?.resetToDefault),
      })
    : baseStored;
  const sourceForApply = draft.detached && draft.source ? { ...draft.source, resetConfig: undefined } : (draft.source ?? {});
  const mine = applySource(saveTarget, sourceForApply);
  if (draft.name !== undefined) mine.name = draft.name.trim();
  if (draft.enabled !== undefined) mine.enabled = draft.enabled;
  if (draft.patterns !== undefined) mine.files = withFilePatterns(activeProvider, patternLines(draft.patterns), current);
  if (draft.leftOut !== undefined) mine.exclude = [...exclusions(current).paths, ...patternLines(draft.leftOut)];
  if (draft.trigger?.resetToDefault && !draft.detached) {
    delete mine.trigger;
  } else if (triggerDirty && !(draft.detached && draft.trigger?.resetToDefault)) {
    mine.trigger = buildProviderTrigger(activeProvider.trigger, draft.trigger);
  }
  return mine;
}

function AutomaticFeedsSection({
  provider,
  listsFiles,
  draft,
  errors,
  onChange,
  onLeave,
}: Readonly<{
  provider: FeedProviderDef;
  /** Undefined until the provider’s status is known. */
  listsFiles: boolean | undefined;
  draft: Pick<ProviderSettingsDraft, "patterns" | "leftOut">;
  errors: Record<string, string>;
  onChange: (next: Pick<ProviderSettingsDraft, "patterns" | "leftOut">) => void;
  onLeave: () => void;
}>) {
  const value = draft.patterns ?? patternText(provider);
  const leftOut = draft.leftOut ?? leftOutText(provider);
  const errorOf = (name: string) => Object.entries(errors).find(([field]) => field.startsWith(name))?.[1];
  const next = withFilePatterns(provider, patternLines(value)).filter((f) => hasUnescapedStar(f.match));
  const templates = next.flatMap((entry) => {
    const sets = describeFileTemplate(entry);
    return sets ? [{ match: entry.match, sets }] : [];
  });
  const lost = filePatterns(provider).filter((f) => describeFileTemplate(f)).length - templates.length;
  return (
    <Section title="Add feeds automatically">
      {listsFiles === false && (
        <Note severity="warning">
          <p>This provider now serves a single file, so nothing is added. Clear the patterns to remove them.</p>
        </Note>
      )}
      <Field
        label="Files to add"
        help="One pattern on each line. Every file whose path matches one of them becomes a feed, now and when new files appear, up to the limit per provider. * matches within a folder and ** across folders: lists/*.txt takes the text files in lists, and **/*.txt those in every folder. New feeds are in no bundle, so they block nothing until you add them to one. Changing a pattern keeps the feeds you have."
        error={errorOf("files")}
        optional
      >
        <textarea
          aria-label="Files to add"
          rows={Math.max(2, Math.min(8, value.split("\n").length + 1))}
          spellCheck={false}
          value={value}
          placeholder="lists/*.txt"
          onChange={(e) => onChange({ patterns: e.target.value })}
          onBlur={onLeave}
        />
      </Field>
      {templates.map(({ match, sets }) => (
        <p className="under" key={match}>
          New feeds{next.length > 1 && <> of <code>{escapeControl(match)}</code></>} start with {sets}.
        </p>
      ))}
      {lost > 0 && (
        <Note severity="warning" title="Removes what new feeds start with">
          <p>A pattern you removed also said how its new feeds start. Your current feeds stay as they are.</p>
        </Note>
      )}
      <Field
        label="Files to leave out"
        help="One pattern on each line, written like those above. A file that matches one of them never becomes a feed on its own, also when a pattern above matches it. Feeds you have already are kept."
        error={errorOf("exclude")}
        optional
      >
        <textarea
          aria-label="Files to leave out"
          rows={Math.max(2, Math.min(8, leftOut.split("\n").length + 1))}
          spellCheck={false}
          value={leftOut}
          placeholder="lists/old-*.txt"
          onChange={(e) => onChange({ leftOut: e.target.value })}
          onBlur={onLeave}
        />
      </Field>
    </Section>
  );
}

/** The single files that a provider never makes feeds of. Each goes at once: it is not part of the settings draft. */
function ProviderExclusions({
  provider,
  sourceVersion,
  disabled,
  onSourceConflict,
}: Readonly<{
  provider: FeedProviderDef & { id: string };
  sourceVersion: string | undefined;
  disabled: boolean;
  onSourceConflict: () => void;
}>) {
  const { notify } = useLiveSession();
  const applyFiles = useApplyProviderFiles();
  const { paths } = exclusions(provider);
  if (paths.length === 0) return null;

  async function remove(pattern: string) {
    try {
      await applyFiles.mutateAsync({
        id: provider.id,
        body: { unignore: [pattern], ...(sourceVersion ? { source_version: sourceVersion } : {}) },
      });
      notify(`Removed exclusion ${pattern}`);
    } catch (e) {
      if (isSourceChangedError(e)) onSourceConflict();
    }
  }

  const removing = applyFiles.isPending ? applyFiles.variables.body.unignore?.[0] : undefined;
  return (
    <Section title="Ignored files">
      {applyFiles.error && !isSourceChangedError(applyFiles.error) && (
        <Note severity="warning">{mapWriteError(applyFiles.error).message}</Note>
      )}
      <div className="check-history">
        <ol>
          {paths.map((pattern) => (
            <li key={pattern}>
              <div className="row">
                <span>{escapeControl(pattern)}</span>
                <button
                  type="button"
                  className="text-link"
                  aria-label={`Remove exclusion ${pattern}`}
                  disabled={disabled || applyFiles.isPending}
                  onClick={() => void remove(pattern)}
                >
                  {removing === pattern ? "Removing…" : "Remove"}
                </button>
              </div>
            </li>
          ))}
        </ol>
      </div>
    </Section>
  );
}

function ProviderSettingsForm({
  provider,
  listsFiles,
  waiting,
  go,
  resolved,
  settingsState,
  onSettingsStateChange,
  onReload,
  onSourceEdited,
  copy,
}: Readonly<{
  provider: FeedProviderDef & { id: string };
  listsFiles: boolean | undefined;
  /** Why the provider waits for its plugin, which has to accept a change of its source. */
  waiting: string | null | undefined;
  go: Go;
  resolved: ResolvedView;
  settingsState: ProviderSettingsState;
  onSettingsStateChange: Dispatch<SetStateAction<ProviderSettingsState>>;
  /** Absent for a copy. */
  onReload?: ReloadEntity;
  onSourceEdited: (sourceConfigChanged: boolean) => void;
  /** The provider is a copy that isn't saved yet. */
  copy?: { providers: readonly FeedProviderDef[]; missing: string[][]; note: ReactNode; cancel: () => void };
}>) {
  const qc = useQueryClient();
  const { notify } = useLiveSession();
  const saveProvider = useSaveEntity("feed-providers");
  const queuesQuery = useEntities("sqs-queues");
  const proxiesQuery = useEntities("proxies");
  const storesQuery = useEntities("trust-stores");
  const secretsQuery = useSecrets();
  const modulesQuery = useDownloadModules();
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);

  const liveEffective = useMemo(
    () => ({ ...provider, ...asProviderDef(resolved.effective, provider) }),
    [provider, resolved.effective],
  );
  const liveStored = useMemo(() => asProviderDef(resolved.stored, provider), [provider, resolved.stored]);
  const liveInherited = useMemo(() => asProviderDef(resolved.inherited, {}), [resolved.inherited]);

  const { editSnapshot, draft, saveError, serverErrors, conflict } = settingsState;
  const conflictReload = useEntityConflictReload(
    onReload,
    () => {
      resetForm();
      void qc.invalidateQueries({ queryKey: qk.config("feed-providers") });
    },
    conflict,
  );

  const activeProvider = editSnapshot?.effective ?? liveEffective;
  const activeStored = editSnapshot?.base.stored ?? liveStored;
  const detached = Boolean(draft.detached);
  const triggerInherited = Boolean(activeProvider.preset && !detached && activeStored.trigger === undefined);
  const canResetTriggerToPreset = Boolean(activeProvider.preset && !detached && !triggerInherited);
  const proxiesConfirmed = proxiesQuery.isSuccess;
  const secretsConfirmed = secretsQuery.isSuccess;
  const storesConfirmed = storesQuery.isSuccess;
  const queuesConfirmed = queuesQuery.isSuccess;

  const name = draft.name ?? activeProvider.name ?? "";
  const enabled = draft.enabled ?? activeProvider.enabled !== false;

  const triggerDirty = isTriggerDraftDirty(activeProvider.trigger, draft.trigger, triggerInherited);
  const dirty = isProviderDraftDirty(activeProvider, draft, triggerInherited);
  const clientTriggerErrors = useMemo(
    () => (triggerDirty ? validateTriggerDraft(activeProvider.trigger, draft.trigger) : {}),
    [triggerDirty, activeProvider.trigger, draft.trigger],
  );
  const triggerFieldErrors = useMemo(
    () => ({ ...serverErrors, ...clientTriggerErrors }),
    [serverErrors, clientTriggerErrors],
  );

  function patchSettings(partial: Partial<ProviderSettingsState>) {
    onSettingsStateChange((prev) => ({ ...prev, ...partial }));
  }

  function updateDraft(updater: (prev: ProviderSettingsDraft) => ProviderSettingsDraft) {
    onSettingsStateChange((prev) => {
      const next = updater(prev.draft);
      const baseEffective = prev.editSnapshot?.effective ?? liveEffective;
      const baseStored = prev.editSnapshot?.base.stored ?? liveStored;
      const inherited = Boolean(baseEffective.preset && baseStored.trigger === undefined);
      if (!isProviderDraftDirty(baseEffective, next, inherited) && !typedText(baseEffective, prev.draft, next)) {
        return initialProviderSettingsState();
      }
      return {
        ...prev,
        editSnapshot: prev.editSnapshot ?? {
          base: { stored: liveStored, revision: resolved.revision ?? null },
          effective: liveEffective,
        },
        draft: next,
        saveError: "",
        serverErrors: {},
      };
    });
  }

  function resetForm() {
    onSettingsStateChange(initialProviderSettingsState());
  }

  /** Without an edit, a field that is left shows what is saved again. */
  function leaveField() {
    if (!dirty && !copy) resetForm();
  }

  async function handleSaveFailure(e: unknown, base: IntentBaseline<FeedProviderDef>, mine: FeedProviderDef) {
    if (e instanceof IntentConflictError) {
      onSettingsStateChange((prev) => ({
        ...prev,
        conflict: nextIntentConflict(prev.conflict, {
          current: e.current,
          currentStored: e.currentStored as FeedProviderDef,
          currentRevision: e.currentRevision,
          fields: e.fields,
        }),
      }));
      return;
    }
    if (isIntentChangedError(e)) {
      const latest = await fetchProviderResolved(provider.id).catch(() => null);
      onSettingsStateChange((prev) => ({
        ...prev,
        conflict: resolveIntentChangedConflict({
          kind: "provider",
          base,
          mine,
          latest,
          fallbackView: resolved,
          prev: prev.conflict,
        }),
      }));
      return;
    }
    const feedback = mapWriteError(e);
    patchSettings({
      serverErrors: Object.keys(feedback.fields).length > 0 ? feedback.fields : {},
      saveError: feedback.message,
    });
  }

  async function handleSave(reviewed: IntentConflict<FeedProviderDef> | null) {
    patchSettings({ saveError: "", serverErrors: {} });
    const module = modulesQuery.data?.find((m) => m.id === activeProvider.module);
    // While Core's modules can't be read, nobody knows which settings the plugin has.
    const source = module ? withKnownEdits(draft.source ?? {}, formSchema(module)) : (draft.source ?? {});
    const nameProblem = copy && copyNameProblem("feed provider", name, copy.providers);
    const validationErrors: Record<string, string> = {
      ...(nameProblem ? { name: nameProblem } : {}),
      ...validateProviderSourceDraft(activeProvider.module, activeProvider, source, {
        requireFields: copy !== undefined,
        proxies: proxiesQuery.data,
        proxiesConfirmed,
      }),
      ...(triggerDirty ? validateTriggerDraft(activeProvider.trigger, draft.trigger) : {}),
      ...patternProblems(draft),
    };
    if (Object.keys(validationErrors).length > 0) {
      patchSettings({
        serverErrors: validationErrors,
        saveError: Object.values(validationErrors)[0] ?? "Fix the highlighted settings.",
      });
      return;
    }
    const base = editSnapshot?.base ?? { stored: liveStored, revision: resolved.revision ?? null };
    let mine: FeedProviderDef;
    try {
      mine = buildProviderSaveBody({ baseStored: base.stored, liveInherited, activeProvider, resolved, draft: { ...draft, source }, triggerDirty, current: reviewed ? asProviderDef(reviewed.current.effective, activeProvider) : activeProvider });
    } catch (e) {
      patchSettings({ saveError: mapWriteError(e).message });
      return;
    }
    const secretProblem = copy && missingSecretProblem(mine, copy.missing);
    if (secretProblem) {
      patchSettings({ saveError: secretProblem });
      return;
    }
    try {
      if (copy) {
        await saveProvider.mutateAsync({ body: mine });
        notify("Feed provider duplicated");
        go("providers", provider.id);
        return;
      }
      const sourceConfigChanged = isSourceDraftDirty({ ...source, plugin: source.plugin && changingEdits(source.plugin) });
      const sourceEdited =
        sourceConfigChanged ||
        Boolean(draft.detached) ||
        (draft.enabled === true && activeProvider.enabled === false);
      await saveProvider.mutateAsync({
        id: provider.id,
        body: mine,
        compose: () => composeProviderSettingsSave(provider.id, base, mine, reviewed),
      });
      if (sourceEdited) onSourceEdited(sourceConfigChanged);
      if (draft.patterns !== undefined || draft.leftOut !== undefined) invalidateProviders(qc);
      resetForm();
      notify("Provider saved");
    } catch (e) {
      await handleSaveFailure(e, base, mine);
    }
  }

  return (
    <>
      <InlineEdit
        dirty={dirty || copy !== undefined}
        unsaved={dirty}
        submit={copy && "Create provider"}
        error={saveError}
        cancel={copy ? copy.cancel : resetForm}
        saving={saveProvider.isPending || conflictReload.reloading}
        apply={() => handleSave(null)}
        footerNote={
          conflict && (
            <EntityConflictBanner
              title={conflict.count > 1 ? "Feed provider changed again elsewhere" : "Feed provider changed elsewhere"}
              message={formatConflictMessage("provider", conflict.fields, conflict.count)}
              busy={saveProvider.isPending}
              reloading={conflictReload.reloading}
              reloadError={conflictReload.reloadError}
              onReload={conflictReload.reload}
              onOverwrite={() =>
                void handleSave(conflict).catch((err: unknown) => patchSettings({ saveError: errorMessage(err) }))
              }
            />
          )
        }
      >
        {copy?.note}
        <Section title="Provider settings">
          <ProviderPresetSection
            provider={activeProvider}
            detached={detached}
            deps={{
              presetProblem: resolved.preset_problem,
              secrets: secretsQuery.data ?? [],
              secretsConfirmed,
              proxies: proxiesQuery.data ?? [],
              proxiesConfirmed,
              stores: storesQuery.data ?? [],
              storesConfirmed,
              queues: queuesQuery.data ?? [],
              queuesConfirmed,
            }}
            onDetach={() => updateDraft((d) => ({ ...d, detached: true }))}
            onKeepPreset={() => updateDraft((d) => ({ ...d, detached: false }))}
          />
          <Field label="Name" error={serverErrors.name}>
            <input value={name} maxLength={100} onChange={(e) => updateDraft((d) => ({ ...d, name: e.target.value }))} onBlur={leaveField} />
          </Field>
          <Toggle label="Enabled" value={enabled} onChange={(v) => updateDraft((d) => ({ ...d, enabled: v }))} />
          <ProviderSource
            provider={activeProvider}
            waiting={waiting}
            pluginLink={go.link("plugins", activeProvider.module ?? "")}
            draft={draft.source ?? {}}
            fieldErrors={serverErrors}
            onOpenNested={setNestedReq}
            inheritance={{
              presetId: presetIdOf(activeProvider.preset),
              storedConfig: asRecord(activeStored.config),
              inheritedConfig: asRecord(liveInherited.config),
              provenance: resolved.provenance,
              detached,
            }}
            onChange={(source) => updateDraft((d) => ({ ...d, source }))}
          />
          <ProviderTriggerEditor
            saved={activeProvider.trigger}
            draft={draft.trigger ?? {}}
            queues={queuesQuery.data ?? []}
            onOpenNested={setNestedReq}
            onChange={(trigger) => updateDraft((d) => ({ ...d, trigger }))}
            fieldErrors={triggerFieldErrors}
            canResetToPreset={canResetTriggerToPreset}
          />
        </Section>
        {(listsFiles || filePatterns(activeProvider).length > 0 || exclusions(activeProvider).patterns.length > 0) && (
          <AutomaticFeedsSection
            provider={activeProvider}
            listsFiles={listsFiles}
            draft={draft}
            errors={serverErrors}
            onChange={(next) => updateDraft((d) => ({ ...d, ...next }))}
            onLeave={leaveField}
          />
        )}
      </InlineEdit>
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </>
  );
}

function ProviderSettingsTab({
  provider,
  status,
  settingsState,
  onSettingsStateChange,
  onClearDrafts,
  onSourceEdited,
  onSourceConflict,
  onDuplicate,
  go,
}: Readonly<{
  provider: FeedProviderDef & { id: string };
  status: ProviderStatus | undefined;
  settingsState: ProviderSettingsState;
  onSettingsStateChange: Dispatch<SetStateAction<ProviderSettingsState>>;
  onClearDrafts: () => void;
  onSourceEdited: (sourceConfigChanged: boolean) => void;
  onSourceConflict: () => void;
  onDuplicate: () => void;
  go: Go;
}>) {
  const { notify } = useLiveSession();
  const resolvedQuery = useProviderResolved(provider.id);
  const deleteProvider = useDeleteEntity("feed-providers");
  const refsQuery = useReferences("feed_provider", provider.id);

  async function handleDelete() {
    try {
      await deleteProvider.mutateAsync(provider.id);
      onClearDrafts();
      notify(`Deleted provider ${provider.name || provider.id}`);
      go.list();
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <>
      {resolvedQuery.isPending && (
        <LoadingCards cards={[["Provider settings", 9], ["Add feeds automatically", 1]]}>Loading provider settings…</LoadingCards>
      )}
      {resolvedQuery.error && (
        <ReadErrorNote
          title="Could not load provider settings"
          error={resolvedQuery.error}
          inCard={!resolvedQuery.data}
          onRetry={() => void resolvedQuery.refetch()}
        />
      )}
      {resolvedQuery.data && (
        <ProviderSettingsForm
          provider={provider}
          listsFiles={status?.lists_files}
          waiting={status?.waiting}
          go={go}
          resolved={resolvedQuery.data}
          settingsState={settingsState}
          onSettingsStateChange={onSettingsStateChange}
          onReload={resolvedQuery.refetch}
          onSourceEdited={onSourceEdited}
        />
      )}

      <ProviderExclusions
        provider={provider}
        sourceVersion={status?.source_version}
        disabled={settingsState.editSnapshot !== null}
        onSourceConflict={onSourceConflict}
      />

      {resolvedQuery.data && (
        <DuplicateSection
          noun="feed provider"
          dirty={settingsState.editSnapshot !== null}
          problem={copySource(resolvedQuery).problem}
          onDuplicate={onDuplicate}
        />
      )}

      <LiveDeleteSection
        noun="provider"
        name={provider.name || provider.id}
        references={refsQuery.data}
        referencesPending={refsQuery.isPending}
        referencesError={refsQuery.isError}
        onRetryReferences={() => void refsQuery.refetch()}
        disabledReason={provider.system ? "Built-in system providers cannot be deleted." : undefined}
        onDelete={handleDelete}
      />
    </>
  );
}

/** The form for a copy of the provider, with what the original sets but not the files that are its feeds. */
function DuplicateProviderPanel({
  source,
  status,
  feeds,
  providers,
  copy,
  go,
  onClose,
}: Readonly<{
  source: FeedProviderDef;
  status: ProviderStatus | undefined;
  feeds: readonly FeedDef[];
  providers: readonly FeedProviderDef[];
  copy: ProviderCopy<FeedProviderDef>;
  go: Go;
  onClose: () => void;
}>) {
  const [settingsState, setSettingsState] = useState(initialProviderSettingsState);
  const count = feeds.filter((f) => f.provider === source.id).length;
  const excluded = copy.provider.exclude?.length ?? 0;
  const patterns = filePatterns(source).map((f) => f.match);
  const note = (
    <>
      <MissingSecretsNote missing={copy.missing} />
      <Note title="The copy starts without feeds">
        <p>
          {count > 0 && <>{escapeControl(source.name || source.id || "")} keeps its {countLabel(count, "feed")}. </>}
          After you create the copy, choose its files under Files.
          {patterns.length > 0 && <> The original adds feeds automatically for <code>{patterns.map(escapeControl).join(", ")}</code>. The copy doesn’t, unless you enter a pattern below.</>}
          {excluded > 0 && <> The copy ignores the same files as the original.</>}
        </p>
      </Note>
    </>
  );
  return (
    <CopyPanel title="Duplicate feed provider" onClose={onClose}>
      {(close) => (
        <ProviderSettingsForm
          provider={copy.provider}
          listsFiles={status?.lists_files}
          waiting={status?.waiting}
          go={go}
          resolved={copy.resolved}
          settingsState={settingsState}
          onSettingsStateChange={setSettingsState}
          onSourceEdited={() => {}}
          copy={{ providers, missing: copy.missing, note, cancel: close }}
        />
      )}
    </CopyPanel>
  );
}

function listsFilesCapabilityOf(
  status: ProviderStatus | undefined,
  isError: boolean,
): ListsFilesCapability {
  if (status !== undefined) return status.lists_files ? "lists" : "single";
  return isError ? "error" : "loading";
}

export function LiveProviderInspector({
  providerId,
  tab: routeTab,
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
  // Until a copy can start, its settings say what is missing.
  const tab = routeTab === "Duplicate" ? "Settings" : routeTab;
  const saveName = useRenameEntity("feed-providers", providerId);
  const qc = useQueryClient();
  const providersQuery = useEntities("feed-providers");
  const feedsQuery = useEntities("feeds");
  const bundlesQuery = useEntities("bundles");
  const queuesQuery = useEntities("sqs-queues");
  const modulesQuery = useDownloadModules();

  const [filesState, setFilesState] = useState<ProviderFilesState>(() => initialProviderFilesState());
  const [settingsState, setSettingsState] = useState<ProviderSettingsState>(initialProviderSettingsState);
  const lastStatusRefreshKeyRef = useRef<string | null>(null);

  const provider = providersQuery.data?.find(
    (p): p is FeedProviderDef & { id: string } => p.id === providerId,
  );
  const check = useProviderCheck(providerId, provider?.enabled);
  const statusQuery = check.statusQuery;
  const discoveriesQuery = useProviderDiscoveries(providerId, Boolean(provider));
  const mod = modulesQuery.data?.find((m) => m.id === provider?.module);
  const listsFilesCapability = listsFilesCapabilityOf(statusQuery.data, statusQuery.isError);
  const allowedFormats = useMemo(
    () => moduleFormats(mod).map((value) => ({ value, label: feedFormatLabel(value) })),
    [mod],
  );
  const settingsDirty = settingsState.editSnapshot !== null;
  // A preview reads a file with the options its files entry sets. A selected file that the page no
  // longer lists keeps the one it was selected with: an edit of the entries ends it.
  const entries = provider && JSON.stringify([provider.files, provider.exclude]);
  const [previewedEntries, setPreviewedEntries] = useState(entries);
  if (entries !== previewedEntries) {
    setPreviewedEntries(entries);
    setFilesState((prev) => ({
      ...prev,
      selectedMap: new Map(Array.from(prev.selectedMap, ([path, file]) => [path, { ...file, previews: [] }])),
    }));
  }
  const pendingReview = discoveriesQuery.data?.pending ?? [];
  const pendingReviewIds = new Set(pendingReview.map((p) => p.feed));
  const activeReviewSelectedCount = Array.from(filesState.review.selected).filter((id) =>
    pendingReviewIds.has(id),
  ).length;
  const filesDirty =
    filesState.selectedMap.size > 0 ||
    activeReviewSelectedCount > 0;

  const statusData = statusQuery.data;
  const statusSourceVersion = statusData ? statusData.source_version : null;
  const statusRefreshKey = statusData
    ? `${statusData.source_version}|${statusData.last_check ?? ""}|${statusData.listing?.files ?? ""}|${statusData.listing?.whole ?? ""}`
    : null;

  if (statusSourceVersion && filesState.sourceVersion === null) {
    setFilesState({ ...filesState, sourceVersion: statusSourceVersion });
  } else if (statusSourceVersion && filesState.sourceVersion !== statusSourceVersion) {
    const hadDrafts = hasSourceBoundFilesDrafts(filesState);
    setFilesState(
      initialProviderFilesState(
        statusSourceVersion,
        hadDrafts ? SOURCE_REFRESHED_NOTICE : filesState.sourceNotice,
      ),
    );
  }

  useEffect(() => {
    if (!statusRefreshKey) return;
    const prevKey = lastStatusRefreshKeyRef.current;
    lastStatusRefreshKeyRef.current = statusRefreshKey;
    if (prevKey !== null && prevKey !== statusRefreshKey) {
      if (statusSourceVersion) {
        void qc.resetQueries({
          queryKey: qk.provider(providerId, "listing"),
          predicate: (q) =>
            (q.state.data as { source_version?: string } | undefined)?.source_version !== statusSourceVersion,
        });
      }
      void qc.invalidateQueries({
        queryKey: qk.provider(providerId, "listing"),
        predicate: (q) =>
          !statusSourceVersion ||
          (q.state.data as { source_version?: string } | undefined)?.source_version === statusSourceVersion,
      });
      void qc.invalidateQueries({ queryKey: qk.provider(providerId, "skipped") });
      void qc.invalidateQueries({ queryKey: qk.provider(providerId, "discoveries") });
    }
  }, [providerId, qc, statusRefreshKey, statusSourceVersion]);

  function handleSourceEdited(sourceConfigChanged: boolean) {
    check.notifySourceEdited();
    if (sourceConfigChanged) {
      setFilesState(initialProviderFilesState());
      qc.removeQueries({ queryKey: qk.provider(providerId, "listing") });
      void qc.invalidateQueries({ queryKey: qk.provider(providerId, "skipped") });
      void qc.invalidateQueries({ queryKey: qk.provider(providerId, "discoveries") });
      void qc.invalidateQueries({ queryKey: qk.provider(providerId, "checks") });
    }
  }

  function handleSourceConflict() {
    setFilesState(initialProviderFilesState(null, SOURCE_CONFLICT_NOTICE));
    qc.removeQueries({ queryKey: qk.provider(providerId, "listing") });
    invalidateProviders(qc);
    invalidateConfig(qc, "feed-providers");
  }

  const { view: copyView } = copySource(useProviderResolved(providerId, routeTab === "Duplicate"));
  const providers = providersQuery.data ?? [];
  const copy = useCopySeed(
    routeTab === "Duplicate",
    // Files would make the same feeds again, or keep the copy from being saved once its source is another.
    provider && copyView
      ? () => ({ source: provider, ...providerCopy<FeedProviderDef>(provider, copyView, providers, { files: [], system: undefined }) })
      : undefined,
  );
  if (copy) {
    return (
      <DuplicateProviderPanel
        source={copy.source}
        status={statusQuery.data}
        feeds={feedsQuery.data ?? []}
        providers={providers}
        copy={copy}
        go={go}
        onClose={() => setTab("Settings")}
      />
    );
  }

  function renderContent() {
    if (providersQuery.isPending) return <Panels tab={tab} setTab={setTab} items={loadingPanels(["Overview", "Files", "Settings"], tab, "Loading provider…")} />;
    if (providersQuery.isError && !provider) {
      return (
        <div className="tab-body">
          <ReadErrorNote
            severity="critical"
            title="Could not load provider"
            error={providersQuery.error}
            inCard
            onRetry={() => void providersQuery.refetch()}
          />
        </div>
      );
    }
    if (!provider) {
      return (
        <div className="tab-body">
          <Note severity="warning" title="Provider not found">
            <p>Core has no feed provider named {escapeControl(providerId)}.</p>
          </Note>
        </div>
      );
    }

    const items: PanelItem[] = [
      {
        label: "Overview",
        content: (
          <ProviderOverviewTab
            provider={provider}
            status={statusQuery.data}
            pendingReview={pendingReview}
            check={check}
            queues={queuesQuery.data ?? []}
            go={go}
            onOpenFiles={() => setTab("Files")}
            onOpenReview={() => setTab("Files", { status: "pending_review" })}
          />
        ),
      },
      {
        label: "Files",
        content: (
          <ProviderFilesTab
            key={provider.id}
            provider={provider}
            status={statusQuery.data}
            statusError={statusQuery.error}
            onRetryStatus={check.retryStatus}
            discoveries={discoveriesQuery.data}
            discoveriesPending={discoveriesQuery.isPending}
            discoveriesError={discoveriesQuery.error}
            onRetryDiscoveries={() => void discoveriesQuery.refetch()}
            feeds={feedsQuery.data ?? []}
            bundles={bundlesQuery.data ?? []}
            listsFilesCapability={listsFilesCapability}
            formatOptions={allowedFormats}
            filesState={filesState}
            onFilesStateChange={setFilesState}
            settingsDirty={settingsDirty}
            onOpenSettings={() => setTab("Settings")}
            onSourceConflict={handleSourceConflict}
            go={go}
          />
        ),
      },
      {
        label: "Settings",
        content: (
          <ProviderSettingsTab
            key={provider.id}
            provider={provider}
            status={statusQuery.data}
            settingsState={settingsState}
            onSettingsStateChange={setSettingsState}
            onClearDrafts={() => {
              setSettingsState(initialProviderSettingsState());
              setFilesState(initialProviderFilesState());
            }}
            onSourceEdited={handleSourceEdited}
            onSourceConflict={handleSourceConflict}
            onDuplicate={() => setTab("Duplicate")}
            go={go}
          />
        ),
      },
    ];
    return <Panels items={items} tab={tab} setTab={setTab} />;
  }

  return (
    <InspectorShell
      title={escapeControl(provider?.name || providerId)}
      rename={provider ? { id: providerId, name: provider.name || providerId, save: saveName } : undefined}
      unsaved={settingsDirty || filesDirty}
      dismiss={dismiss}
    >
      {renderContent()}
    </InspectorShell>
  );
}
