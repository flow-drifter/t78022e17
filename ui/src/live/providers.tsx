import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  ArrowRight,
  ChevronDown,
  Download,
  FolderGit2,
  Plus,
  RefreshCw,
  ScanSearch,
  Trash2,
  X,
} from "lucide-react";
import { errorMessage } from "@/api/errors";
import { readOrder } from "@/api/order";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import {
  useApplyProviderFiles,
  useCheckProviderNow,
  useDownloadModules,
  useFeedPresets,
  useInstallFeedPreset,
  useProbeProviderFiles,
  useProviderChecks,
  useProviderListing,
  useProviderResolved,
  useProviderSkipped,
  useProviderStatus,
  useProviderStatuses,
} from "@/api/queries/lists";
import type { FeedFormat } from "@/api/schema";
import type {
  ApplyFileAdd,
  ApplyFilesRequest,
  BundleDef,
  CheckNow,
  FeedDef,
  FeedProviderDef,
  Page,
  ProviderCheckView,
  ProviderFile,
  ProviderStatus,
  ResolvedView,
  SkippedCounts,
} from "@/api/types";
import { FEED_FORMATS, moduleFormats } from "@/lib/feed-formats";
import { parseTime, timeOrder } from "@/lib/format";
import { generateEntityId } from "@/lib/ids";
import { CHECK_TRIGGER } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  Action,
  ActionHint,
  Choice,
  FactList,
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
  type PanelItem,
} from "../../console/primitives";
import { fmt, queryTime, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { bundleAcceptsFormat, feedFormatLabel } from "./download-url";
import {
  composeProviderSettingsSave,
  fetchProviderResolved,
  formatConflictMessage,
  IntentConflictError,
  isIntentChangedError,
  type IntentBaseline,
  type IntentConflict,
} from "./intent-conflict";
import { useLiveSession } from "./provider";
import { applySource, ProviderSource, type SourceDraft } from "./provider-source";
import {
  buildProviderTrigger,
  isTriggerDraftDirty,
  ProviderTriggerEditor,
  validateTriggerDraft,
  type TriggerDraft,
} from "./provider-trigger";
import { EntityConflictBanner } from "./references";
import { shouldSelectLiveRow } from "./resources";
import { mapWriteError } from "./write-feedback";

const LISTING_PAGE_LIMIT = 50;
const SKIPPED_PAGE_LIMIT = 50;
const MAX_PROBE_BATCH = 50;
const CHECK_POLL_MS = 3000;
const MAX_TIMEOUT_MS = 2_147_483_647;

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
  };
}

function hasLastCheckAdvanced(lastCheck: string | null, baseline: string | null): boolean {
  return lastCheck !== null && timeOrder(lastCheck, baseline) > 0;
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

function hasScheduledCheckFinished(ask: ProviderCheckAsk, lastCheck: string | null): boolean {
  const anchored = ask.anchoredLastCheck;
  const scheduledAt = validIso(ask.at);
  if (!scheduledAt) {
    return anchored !== undefined && hasLastCheckAdvanced(lastCheck, anchored);
  }
  const reached = lastCheck !== null && timeOrder(lastCheck, scheduledAt) >= 0;
  const pastAnchor = anchored === undefined || hasLastCheckAdvanced(lastCheck, anchored);
  return reached && pastAnchor;
}

function advanceScheduledCheck(ask: ProviderCheckAsk, status: ProviderStatus): ProviderCheckAsk {
  const lastCheck = status.last_check ?? null;
  const anchored = ask.anchoredLastCheck === undefined ? lastCheck : ask.anchoredLastCheck;
  if (status.checking) {
    return ask.sawRunning && ask.anchoredLastCheck !== undefined
      ? ask
      : { ...ask, sawRunning: true, anchoredLastCheck: anchored };
  }
  if (hasScheduledCheckFinished(ask, lastCheck)) {
    return settleProviderCheck(ask, status);
  }
  if (ask.sawRunning) {
    return status.next_check ? deferProviderCheck(ask, status) : settleProviderCheck(ask, status);
  }
  return ask.anchoredLastCheck === undefined ? { ...ask, anchoredLastCheck: lastCheck } : ask;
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
): number | false {
  if (!ask || providerEnabled === false || status?.enabled === false) return false;
  const next = advanceProviderCheck(ask, status);
  if (next.ended) return false;
  if (next.sawRunning || next.phase === "queued") return CHECK_POLL_MS;
  const atMs = parseTime(next.at)?.getTime() ?? null;
  if (atMs === null) return CHECK_POLL_MS;
  return Math.max(CHECK_POLL_MS, Math.min(atMs - Date.now(), MAX_TIMEOUT_MS));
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
  const reqIdRef = useRef(0);

  const statusQuery = useProviderStatus(providerId, (query) =>
    providerCheckPollMs(ask, providerEnabled, query.state.data),
  );
  const status = statusQuery.data;
  const nextAsk = ask ? advanceProviderCheck(ask, status) : null;
  if (nextAsk && nextAsk !== ask) {
    setAsk(nextAsk);
  }
  const activeAsk = nextAsk;
  const progress = activeAsk ? progressOfProviderCheck(activeAsk) : null;

  const settledAnswered = activeAsk?.ended ? activeAsk.answered : null;
  useEffect(() => {
    if (settledAnswered === null) return;
    void qc.invalidateQueries({ queryKey: qk.providerStatus });
    void qc.invalidateQueries({ queryKey: qk.provider(providerId, "checks") });
    void qc.invalidateQueries({ queryKey: qk.provider(providerId, "listing") });
    void qc.invalidateQueries({ queryKey: qk.provider(providerId, "skipped") });
    void qc.invalidateQueries({ queryKey: ["feeds"] });
    void qc.invalidateQueries({ queryKey: qk.config("feeds") });
    void qc.invalidateQueries({ queryKey: qk.review });
  }, [providerId, qc, settledAnswered]);

  async function requestCheck() {
    const reqId = ++reqIdRef.current;
    const preClickLastCheck = status?.last_check ?? null;
    const cachedChecks = qc.getQueryData<Page<ProviderCheckView>>(qk.provider(providerId, "checks"));
    const baselineCheckId = cachedChecks?.items[0]?.id ?? null;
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
    requestCheck,
    dismiss,
  };
}

function providerStatusBadge(
  provider: FeedProviderDef,
  status: ProviderStatus | undefined,
  progress?: ProviderCheckProgress | null,
): { label: string; tone: string } {
  if (provider.enabled === false) return { label: "Disabled", tone: "gray" };
  if (status?.checking || progress?.state === "checking") return { label: "Checking", tone: "blue" };
  if (status?.failing_since) return { label: "Failing", tone: "red" };
  if (status?.paused_until) return { label: "Paused", tone: "amber" };
  return { label: "Enabled", tone: "green" };
}

function triggerSummary(provider: FeedProviderDef): string {
  const trigger = provider.trigger;
  if (!trigger) return CHECK_TRIGGER.dynamic?.label ?? "Learned";
  if (trigger.kind === "cron") return `Cron · ${escapeControl(trigger.cron)}`;
  if (trigger.kind === "sqs") return `SQS · ${escapeControl(trigger.queue)}`;
  return CHECK_TRIGGER.dynamic?.label ?? "Learned";
}

function hasUnescapedStar(match: string): boolean {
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

function InstallPresetPanel() {
  const { notify } = useLiveSession();
  const presetsQuery = useFeedPresets();
  const installPreset = useInstallFeedPreset();
  const [selectedId, setSelectedId] = useState("");

  const presets = presetsQuery.data ?? [];
  const chosen = presets.find((p) => p.id === selectedId);

  async function handleInstall() {
    if (!chosen) throw new Error("Choose a preset.");
    try {
      await installPreset.mutateAsync(chosen.id);
      notify(`Installed preset ${chosen.title}`);
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <PanelAction
      label="Install preset"
      icon={<Download size={15} />}
      title="Install feed preset"
      submit="Install preset"
      submitDisabled={!chosen || installPreset.isPending}
      onOpen={() => setSelectedId("")}
      apply={handleInstall}
    >
      {presetsQuery.isPending && <p>Loading presets…</p>}
      {presetsQuery.error && <Note severity="warning">{errorMessage(presetsQuery.error)}</Note>}
      <div className="field">
        <span>Preset</span>
        <Choice
          label="Preset"
          value={selectedId}
          inherited="Choose a preset…"
          options={presets.map((p) => ({
            value: p.id,
            label: `${escapeControl(p.title)}${p.installed ? " (installed)" : ""}`,
          }))}
          unavailable={(id) => (presets.find((p) => p.id === id)?.installed ? "Installed" : undefined)}
          onChange={setSelectedId}
        />
      </div>
      {chosen && <p>{escapeControl(chosen.description)}</p>}
    </PanelAction>
  );
}

function CreateProviderPanel({ go }: Readonly<{ go: Go }>) {
  const { notify } = useLiveSession();
  const modulesQuery = useDownloadModules();
  const queuesQuery = useEntities("sqs-queues");
  const saveProvider = useSaveEntity("feed-providers");

  const [generatedId, setGeneratedId] = useState(generateEntityId);
  const [name, setName] = useState("");
  const [moduleId, setModuleId] = useState("http");
  const [source, setSource] = useState<SourceDraft>({});
  const [triggerDraft, setTriggerDraft] = useState<TriggerDraft>({});
  const [triggerErrors, setTriggerErrors] = useState<Record<string, string>>({});

  const modules = modulesQuery.data ?? [];
  const queues = queuesQuery.data ?? [];

  async function handleCreate() {
    const trimmedName = name.trim();
    if (!trimmedName) throw new Error("Enter a provider name.");
    const errs = validateTriggerDraft(undefined, triggerDraft);
    if (Object.keys(errs).length > 0) {
      setTriggerErrors(errs);
      throw new Error(Object.values(errs)[0] ?? "Fix the highlighted schedule settings.");
    }
    const trigger = buildProviderTrigger(undefined, triggerDraft);

    try {
      await saveProvider.mutateAsync({
        body: applySource({ id: generatedId, name: trimmedName, module: moduleId, enabled: true, trigger }, source),
      });
      notify(`Created provider ${trimmedName}`);
      go("providers", generatedId);
    } catch (e) {
      const feedback = mapWriteError(e);
      if (Object.keys(feedback.fields).length > 0) {
        setTriggerErrors(feedback.fields);
      }
      throw new Error(feedback.message, { cause: e });
    }
  }

  return (
    <PanelAction
      label="New provider"
      icon={<Plus size={15} />}
      title="New feed provider"
      submit="Create provider"
      submitDisabled={!name.trim()}
      onOpen={() => {
        setGeneratedId(generateEntityId());
        setName("");
        setModuleId("http");
        setSource({});
        setTriggerDraft({});
        setTriggerErrors({});
      }}
      apply={handleCreate}
    >
      <label className="field">
        <span>Name</span>
        <input value={name} maxLength={100} onChange={(e) => setName(e.target.value)} placeholder="My feed source" />
      </label>
      <div className="field">
        <span>Module</span>
        <Choice
          label="Module"
          value={moduleId}
          options={
            modules.length > 0
              ? modules.map((m) => ({ value: m.id, label: escapeControl(m.id) }))
              : [
                  { value: "http", label: "http" },
                  { value: "github", label: "github" },
                  { value: "emerging_threats", label: "emerging_threats" },
                  { value: "alphamountain_threat_1000", label: "alphamountain_threat_1000" },
                  { value: "misp", label: "misp" },
                ]
          }
          onChange={(next) => {
            setModuleId(next);
            setSource(next === "emerging_threats" ? { config: { suricata_version: "8.0.7" } } : {});
          }}
        />
      </div>
      <ProviderSource provider={{ module: moduleId }} draft={source} onChange={setSource} />
      <ProviderTriggerEditor
        saved={undefined}
        draft={triggerDraft}
        queues={queues}
        onChange={(next) => {
          setTriggerDraft(next);
          setTriggerErrors({});
        }}
        fieldErrors={triggerErrors}
        showKindSwitchNotice={false}
      />
    </PanelAction>
  );
}

export function LiveProvidersPage({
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
  const providersQuery = useEntities("feed-providers");
  const statusesQuery = useProviderStatuses();
  const [stateFilter, setStateFilter] = useState<"all" | "enabled" | "disabled">("all");

  const providers = providersQuery.data ?? [];
  const statuses = useMemo(
    () => new Map((statusesQuery.data ?? []).map((s) => [s.provider, s])),
    [statusesQuery.data],
  );

  const needle = search.trim().toLowerCase();
  const visible = providers.filter((p) => {
    if (stateFilter === "enabled" && p.enabled === false) return false;
    if (stateFilter === "disabled" && p.enabled !== false) return false;
    if (!needle) return true;
    return (
      (p.name ?? "").toLowerCase().includes(needle) ||
      (p.id ?? "").toLowerCase().includes(needle) ||
      (p.module ?? "").toLowerCase().includes(needle)
    );
  });

  return (
    <>
      {providersQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load feed providers">
            <p>{errorMessage(providersQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void providersQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      <div className="record-tools">
        <ListSearch label="Search providers" value={search} onChange={(e) => onSearchChange(e.target.value)} />
        <Choice
          small
          label="Filter providers"
          value={stateFilter}
          onChange={(v) => setStateFilter(v as "all" | "enabled" | "disabled")}
          options={[
            { value: "all", label: "All" },
            { value: "enabled", label: "Enabled" },
            { value: "disabled", label: "Disabled" },
          ]}
        />
        <InstallPresetPanel />
        <CreateProviderPanel go={go} />
      </div>
      <div className="grid-scroll">
        <table aria-label="Feed providers" className="grid providers">
          <thead>
            <tr>
              <th>Provider</th>
              <th className="col-secondary">Module</th>
              <th className="col-status">Status</th>
              <th className="col-secondary">Schedule</th>
              <th className="col-secondary">Feeds</th>
              <th className="col-time">Last check</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((p) => {
              const id = p.id ?? "";
              const st = statuses.get(id);
              const badge = providerStatusBadge(p, st);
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
                      <FolderGit2 size={16} />
                      <span>{escapeControl(p.name || id)}</span>
                    </a>
                  </td>
                  <td className="col-secondary">{escapeControl(p.module ?? "—")}</td>
                  <td>
                    <State tone={badge.tone}>{badge.label}</State>
                  </td>
                  <td className="col-secondary">{triggerSummary(p)}</td>
                  <td className="col-secondary">{st ? fmt(st.feeds.length) : "—"}</td>
                  <td>{st?.last_check ? relativeTime(st.last_check, undefined, { inline: true }) : "—"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {providersQuery.isPending && <p className="log-empty">Loading feed providers…</p>}
        {!providersQuery.isPending && !providersQuery.error && visible.length === 0 && (
          <p className="log-empty">No feed providers configured.</p>
        )}
      </div>
      <footer className="live-pager">
        <output>
          Showing {fmt(visible.length)} of {fmt(providers.length)}{" "}
          {providers.length === 1 ? "provider" : "providers"}
        </output>
      </footer>
    </>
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
    const detail = matched?.error ? escapeControl(matched.error) : "The provider check failed.";
    return (
      <Note severity="critical" title="Check failed" action={dismissButton}>
        <p>{detail}</p>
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

function ProviderOverviewTab({
  provider,
  status,
  check,
  go,
  onOpenFiles,
}: Readonly<{
  provider: FeedProviderDef & { id: string };
  status: ProviderStatus | undefined;
  check: ReturnType<typeof useProviderCheck>;
  go: Go;
  onOpenFiles: () => void;
}>) {
  const checksQuery = useProviderChecks(provider.id);
  const feedsQuery = useEntities("feeds");

  const badge = providerStatusBadge(provider, status, check.progress);
  const ownedFeeds = (feedsQuery.data ?? []).filter((f) => f.provider === provider.id);
  const checks = checksQuery.data?.items ?? [];
  const skipped = status?.skipped;
  const skippedCount = skippedTotal(skipped);
  const hitLimitCount = skippedLimitTotal(skipped);

  return (
    <>
      <Identity icon={<FolderGit2 size={22} />} title={escapeControl(provider.name || provider.id)}>
        <State tone={badge.tone}>{badge.label}</State>
        <span> · {escapeControl(provider.module ?? "—")}</span>
      </Identity>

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

      {status?.paused_until && (
        <Note severity="warning" title="Provider paused">
          <p>Cooldown active until {timestamp(status.paused_until)}.</p>
        </Note>
      )}

      {skipped && skippedCount > 0 && (
        <Note
          severity={hitLimitCount > 0 ? "warning" : undefined}
          title={skippedBannerTitle(skippedCount, hitLimitCount)}
          action={
            <button type="button" className="text-link" onClick={onOpenFiles}>
              View skipped files
            </button>
          }
        >
          <p>{skippedSummaryParts(skipped).join("; ")}.</p>
          {hitLimitCount > 0 && (
            <p className="under">
              Remove unused feeds or raise the per-provider cap in Settings, then check this provider again.
            </p>
          )}
        </Note>
      )}

      <Section title="Status">
        <FactList
          rows={[
            { label: "Schedule", value: triggerSummary(provider) },
            { label: "Next check", value: status?.next_check ? timestamp(status.next_check) : "—" },
            { label: "Last check", value: status?.last_check ? relativeTime(status.last_check) : "—" },
            { label: "Feeds", value: fmt(ownedFeeds.length) },
            ...(skippedCount > 0 ? [{ label: "Skipped files", value: fmt(skippedCount) }] : []),
            { label: "24h failures", value: fmt(status?.failures_24h ?? 0) },
          ]}
        />
      </Section>

      <QuickActions>
        {provider.enabled === false ? (
          <UnavailableAction reason="Enable this provider in Settings to check it.">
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

      <Section title="Feeds from this provider">
        {ownedFeeds.length === 0 ? (
          <p className="muted">No feeds created yet. Open the Files tab to browse and add files.</p>
        ) : (
          ownedFeeds.map((f) => (
            <LinkRow
              key={f.id}
              go={go}
              page="feeds"
              id={f.id ?? ""}
              label={escapeControl(f.name || f.id || "")}
              meta={feedFormatLabel(f.format)}
            />
          ))
        )}
      </Section>

      <Section title="Recent checks">
        {checksQuery.error && (
          <Note severity="warning" title="Could not load check history">
            <p>{errorMessage(checksQuery.error)}</p>
          </Note>
        )}
        {checksQuery.isPending && <p>Loading checks…</p>}
        {checks.length === 0 && !checksQuery.isPending && !checksQuery.error && (
          <p className="muted">No checks recorded yet.</p>
        )}
        {checks.length > 0 && (
          <div className="check-history">
            <ol>
              {checks.slice(0, 10).map((c) => (
                <li key={c.id}>
                  <div className="row">
                    <span>{relativeTime(c.t)}</span>
                    <span className={c.ok ? "green" : "red"}>{c.ok ? "Successful" : "Failed"}</span>
                  </div>
                  {!c.ok && c.error && <div className="under">{escapeControl(c.error)}</div>}
                </li>
              ))}
            </ol>
          </div>
        )}
      </Section>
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

function fileFormatBadge(file: ProviderFile): string {
  if (file.confirmed_format) return `${feedFormatLabel(file.confirmed_format)} (confirmed)`;
  if (file.detect_outcome === "detected" && file.detected_format) {
    return `${feedFormatLabel(file.detected_format)} (detected)`;
  }
  if (file.detect_outcome === "ambiguous") {
    const cands = file.detect_candidates.map(feedFormatLabel).join(" / ");
    return cands ? `Ambiguous (${cands})` : "Ambiguous";
  }
  if (file.detect_outcome === "empty") return "Empty (manual format required)";
  if (file.detect_outcome === "unrecognized") return "Unrecognized (manual format required)";
  if (file.detect_outcome === "error") return "Probe error";
  return "Not probed";
}

function describeFileTemplate(
  entry: NonNullable<FeedProviderDef["files"]>[number],
): string | null {
  const parts: string[] = [];
  const raw = entry.feed;
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const obj = raw as Record<string, unknown>;
    if (typeof obj.format === "string") parts.push(`format: ${feedFormatLabel(obj.format)}`);
    if (typeof obj.name === "string" && obj.name.trim()) parts.push(`name: ${escapeControl(obj.name)}`);
    if (typeof obj.category === "string" && obj.category.trim()) {
      parts.push(`category: ${escapeControl(obj.category)}`);
    }
    if (obj.modes && typeof obj.modes === "object") parts.push("custom modes");
    if (obj.update_gates && typeof obj.update_gates === "object") parts.push("custom update gates");
    if (obj.rule_policy && typeof obj.rule_policy === "object") parts.push("custom rule policy");
    if (parts.length === 0 && Object.keys(obj).length > 0) parts.push("custom feed settings");
  }
  if (typeof entry.default_category === "string" && entry.default_category.trim()) {
    parts.push(`default category: ${escapeControl(entry.default_category)}`);
  }
  return parts.length > 0 ? parts.join(", ") : null;
}

function fileStateLabel(file: ProviderFile): { label: string; tone: string } {
  if (file.feed) return { label: "Feed", tone: "green" };
  if (file.excluded) return { label: "Excluded", tone: "gray" };
  if (file.no_feed === "provider_cap") return { label: "Provider cap", tone: "amber" };
  if (file.no_feed === "install_limit") return { label: "Install limit", tone: "amber" };
  if (file.no_feed === "pending") return { label: "Pending", tone: "blue" };
  if (file.selected) return { label: "Selected", tone: "blue" };
  return { label: "Available", tone: "gray" };
}

type FileBatchAction = "add" | "ignore" | "unignore" | "remove";

function resolveBatchAction(chosen: readonly ProviderFile[], action: FileBatchAction): FileBatchAction {
  const hasActiveFeeds = chosen.some((f) => Boolean(f.feed));
  const canRemove = chosen.length > 0 && chosen.every((f) => Boolean(f.feed));
  if (action === "remove" && !canRemove) return "add";
  if ((action === "ignore" || action === "unignore") && hasActiveFeeds) return "add";
  return action;
}

function ProviderFilesBatchPanel({
  chosen,
  feeds,
  bundles,
  formatOptions,
  action,
  onActionChange,
  removeConfirmed,
  onRemoveConfirmedChange,
  manualFormats,
  onManualFormatChange,
  targetBundle,
  onTargetBundleChange,
  error,
  busy,
  onClear,
  onApply,
}: Readonly<{
  chosen: readonly ProviderFile[];
  feeds: readonly FeedDef[];
  bundles: readonly BundleDef[];
  formatOptions: readonly { value: string; label: string }[];
  action: FileBatchAction;
  onActionChange: (next: FileBatchAction) => void;
  removeConfirmed: boolean;
  onRemoveConfirmedChange: (next: boolean) => void;
  manualFormats: ReadonlyMap<string, FeedFormat>;
  onManualFormatChange: (file: string, fmt: FeedFormat) => void;
  targetBundle: string;
  onTargetBundleChange: (id: string) => void;
  error: string;
  busy: boolean;
  onClear: () => void;
  onApply: () => void;
}>) {
  const removable = chosen.filter((f) => Boolean(f.feed));
  const hasActiveFeeds = removable.length > 0;
  const canRemove = removable.length === chosen.length && removable.length > 0;
  const canIgnore = !hasActiveFeeds;
  const effectiveAction = resolveBatchAction(chosen, action);
  const needsManualFormat = chosen.filter((f) => !f.feed && !fileAutoFormat(f));
  const unresolved = effectiveAction === "add" && needsManualFormat.some((f) => !manualFormats.has(f.file));

  const globExclusionsOnChosen = Array.from(
    new Set(
      chosen.flatMap((f) => (f.excluded_by ?? []).filter((pat) => hasUnescapedStar(pat))),
    ),
  );

  const resolvedFormatFor = (f: ProviderFile): FeedFormat | null => {
    if (f.feed) {
      const existing = feeds.find((item) => item.id === f.feed);
      return existing?.format ?? fileAutoFormat(f);
    }
    return fileAutoFormat(f) ?? manualFormats.get(f.file) ?? null;
  };
  const compatibleBundles = bundles.filter(
    (b) => !b.trial_profile && chosen.every((f) => bundleAcceptsFormat(b.purpose, resolvedFormatFor(f))),
  );
  const validBundle =
    targetBundle && compatibleBundles.some((b) => b.id === targetBundle) ? targetBundle : "";
  const affectedBundles = bundles.filter((b) =>
    (b.feeds ?? []).some((m) => removable.some((f) => f.feed === m.feed)),
  );

  const actionOptions = [
    { value: "add", label: "Add feeds (and optionally attach to bundle)" },
    ...(canIgnore ? [{ value: "ignore", label: "Ignore files" }] : []),
    ...(!hasActiveFeeds ? [{ value: "unignore", label: "Unignore files" }] : []),
    ...(canRemove ? [{ value: "remove", label: "Remove existing feeds" }] : []),
  ];

  const removeNeedsConfirm = effectiveAction === "remove" && !removeConfirmed;

  return (
    <div className="file-selection">
      <div className="row">
        <strong>Batch file action ({fmt(chosen.length)} selected)</strong>
        <button type="button" className="text-link" onClick={onClear}>
          Clear selection
        </button>
      </div>
      <Choice
        label="File action"
        value={effectiveAction}
        options={actionOptions}
        onChange={(v) => onActionChange(v as FileBatchAction)}
      />
      {hasActiveFeeds && !canRemove && (
        <p className="under">
          Active feeds stay active when ignoring files. Select only existing feeds to remove them, or unselect active
          feeds to ignore available files.
        </p>
      )}
      {effectiveAction === "add" &&
        needsManualFormat.map((f) => (
          <div key={f.file} className="field">
            <span>
              {escapeControl(f.file)} · <small>{fileFormatBadge(f)}</small>
            </span>
            <Choice
              label={`Format for ${f.file}`}
              inherited="Choose format…"
              options={formatOptions}
              value={manualFormats.get(f.file) ?? ""}
              onChange={(val) => onManualFormatChange(f.file, val as FeedFormat)}
            />
          </div>
        ))}
      {effectiveAction === "add" && !unresolved && (
        <Choice
          label="Target bundle"
          value={validBundle}
          onChange={onTargetBundleChange}
          options={[
            { value: "", label: "No bundle" },
            ...compatibleBundles.map((b) => ({ value: b.id ?? "", label: escapeControl(b.name || b.id || "") })),
          ]}
        />
      )}
      {effectiveAction === "unignore" && globExclusionsOnChosen.length > 0 && (
        <Note>
          <p>
            Matched by exclusion {globExclusionsOnChosen.length === 1 ? "pattern" : "patterns"}{" "}
            {globExclusionsOnChosen.map((p) => escapeControl(p)).join(", ")}. Unignoring individual files only removes
            literal path exclusions; remove a pattern in Effective exclusions to unexclude every matching file.
          </p>
        </Note>
      )}
      {effectiveAction === "remove" && (
        <>
          <Note severity="warning" title="Confirm active feed removal">
            <p>
              Remove {fmt(removable.length)} {removable.length === 1 ? "feed" : "feeds"} (
              {removable
                .map((f) => {
                  const found = feeds.find((item) => item.id === f.feed);
                  return escapeControl(found?.name || f.feed || f.file);
                })
                .join(", ")}
              ) and exclude {removable.length === 1 ? "its file" : "their files"} from future discovery.
              {affectedBundles.length > 0
                ? ` Affected bundles: ${affectedBundles.map((b) => escapeControl(b.name || b.id || "")).join(", ")}.`
                : ""}
            </p>
          </Note>
          <label className="field checkbox-row">
            <input
              type="checkbox"
              checked={removeConfirmed}
              onChange={(e) => onRemoveConfirmedChange(e.target.checked)}
            />
            <span>
              Confirm removing {fmt(removable.length)} {removable.length === 1 ? "active feed" : "active feeds"}
            </span>
          </label>
        </>
      )}
      {error && <Note severity="warning">{error}</Note>}
      <button
        type="button"
        className={effectiveAction === "remove" ? "action secondary danger" : "action primary"}
        disabled={busy || unresolved || removeNeedsConfirm}
        onClick={onApply}
      >
        {busy
          ? "Applying…"
          : effectiveAction === "remove"
            ? `Remove ${fmt(removable.length)} ${removable.length === 1 ? "feed" : "feeds"}`
            : "Apply selection"}
      </button>
    </div>
  );
}

function buildApplyFilesBody(
  chosen: readonly ProviderFile[],
  action: FileBatchAction,
  manualFormats: ReadonlyMap<string, FeedFormat>,
  targetBundle: string,
  bundles: readonly BundleDef[],
  feeds: readonly FeedDef[],
): ApplyFilesRequest {
  const effectiveAction = resolveBatchAction(chosen, action);
  if (effectiveAction === "ignore") return { ignore: chosen.map((f) => f.file) };
  if (effectiveAction === "unignore") return { unignore: chosen.map((f) => f.file) };
  if (effectiveAction === "remove") {
    return { remove: chosen.map((f) => f.feed).filter((fid): fid is string => Boolean(fid)) };
  }
  const resolvedFmt = (f: ProviderFile): FeedFormat | null => {
    if (f.feed) return feeds.find((item) => item.id === f.feed)?.format ?? fileAutoFormat(f);
    return fileAutoFormat(f) ?? manualFormats.get(f.file) ?? null;
  };
  const bundleObj = bundles.find((b) => b.id === targetBundle);
  const bundleCompatible =
    Boolean(bundleObj) && chosen.every((f) => bundleAcceptsFormat(bundleObj?.purpose, resolvedFmt(f)));
  const adds: ApplyFileAdd[] = chosen.map((f) => {
    const fmtVal = resolvedFmt(f);
    return {
      file: f.file,
      ...(fmtVal ? { format: fmtVal } : {}),
      ...(bundleCompatible && targetBundle ? { bundles: [targetBundle] } : {}),
    };
  });
  return { add: adds };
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
        <Note severity="warning" title="Could not load skipped files">
          <p>{errorMessage(skippedQuery.error)}</p>
        </Note>
      )}
      {skippedQuery.isPending && <p>Loading skipped files…</p>}
      {items.length > 0 && (
        <div className="check-history">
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
        </div>
      )}
      {(cursorStack.length > 0 || skippedQuery.data?.next_cursor) && (
        <div className="pager">
          <button
            type="button"
            className="icon"
            aria-label="Previous skipped files page"
            disabled={cursorStack.length === 0}
            onClick={() => setCursorStack((prev) => prev.slice(0, -1))}
          >
            <ArrowLeft size={15} />
          </button>
          <button
            type="button"
            className="icon"
            aria-label="Next skipped files page"
            disabled={!skippedQuery.data?.next_cursor}
            onClick={() => {
              const nextCursor = skippedQuery.data?.next_cursor;
              if (nextCursor) setCursorStack((prev) => [...prev, nextCursor]);
            }}
          >
            <ArrowRight size={15} />
          </button>
        </div>
      )}
    </Section>
  );
}

function ProviderFilesTab({
  provider,
  status,
  feeds,
  bundles,
  listsFiles,
  formatOptions,
  go,
}: Readonly<{
  provider: FeedProviderDef & { id: string };
  status: ProviderStatus | undefined;
  feeds: readonly FeedDef[];
  bundles: readonly BundleDef[];
  listsFiles: boolean;
  formatOptions: readonly { value: string; label: string }[];
  go: Go;
}>) {
  const { notify } = useLiveSession();
  const [search, setSearch] = useState("");
  const [cursorStack, setCursorStack] = useState<string[]>([]);
  // Retain full ProviderFile records across pages so cross-page selections validate and submit
  // every selected file cleanly.
  const [selectedMap, setSelectedMap] = useState<Map<string, ProviderFile>>(() => new Map());
  const [batchOpen, setBatchOpen] = useState(false);
  const [action, setAction] = useState<FileBatchAction>("add");
  const [removeConfirmed, setRemoveConfirmed] = useState(false);
  const [manualFormats, setManualFormats] = useState<Map<string, FeedFormat>>(() => new Map());
  const [targetBundle, setTargetBundle] = useState("");
  const [batchError, setBatchError] = useState("");
  const [probeNotice, setProbeNotice] = useState("");
  const [removingExclusion, setRemovingExclusion] = useState<string | null>(null);

  const globEntries = useMemo(
    () => (provider.files ?? []).filter((f) => hasUnescapedStar(f.match)),
    [provider.files],
  );
  const hasMultipleGlobs = globEntries.length > 1;
  const singleGlob = globEntries.length === 1 ? globEntries[0] : undefined;
  const currentGlob = singleGlob?.match ?? "";
  const singleGlobTemplate = singleGlob ? describeFileTemplate(singleGlob) : null;
  const effectiveExclusions = provider.exclude ?? [];
  const [patternDraft, setPatternDraft] = useState<string | null>(null);
  const effectivePattern = patternDraft ?? currentGlob;

  const probeFiles = useProbeProviderFiles();
  const applyFiles = useApplyProviderFiles();

  const cursor = cursorStack.at(-1);
  const trimmed = search.trim();
  const listingQuery = useProviderListing(provider.id, {
    ...(trimmed ? { q: trimmed } : {}),
    ...(cursor ? { cursor } : {}),
    limit: LISTING_PAGE_LIMIT,
  });

  const items = useMemo(() => listingQuery.data?.items ?? [], [listingQuery.data?.items]);
  const liveByPath = useMemo(() => new Map(items.map((f) => [f.file, f])), [items]);
  const chosen = useMemo(
    () => Array.from(selectedMap.values(), (saved) => liveByPath.get(saved.file) ?? saved),
    [selectedMap, liveByPath],
  );

  const unprobedChosen = useMemo(
    () => chosen.filter((f) => !f.detect_outcome || f.detect_outcome === "error"),
    [chosen],
  );
  const probePoolCount =
    chosen.length > 0
      ? unprobedChosen.length > 0
        ? unprobedChosen.length
        : chosen.length
      : items.filter((i) => !i.detect_outcome || i.detect_outcome === "error").length;

  function toggleFile(file: ProviderFile) {
    setBatchError("");
    setProbeNotice("");
    setRemoveConfirmed(false);
    setSelectedMap((prev) => {
      const next = new Map(prev);
      if (next.has(file.file)) next.delete(file.file);
      else next.set(file.file, file);
      return next;
    });
  }

  async function handleProbeSelected() {
    const probingUnprobed = chosen.length === 0 || unprobedChosen.length > 0;
    const rawTargets =
      chosen.length > 0
        ? (unprobedChosen.length > 0 ? unprobedChosen : chosen).map((f) => f.file)
        : items.filter((i) => !i.detect_outcome || i.detect_outcome === "error").map((i) => i.file);
    const targets = rawTargets.slice(0, MAX_PROBE_BATCH);
    const remaining = rawTargets.length - targets.length;
    if (targets.length === 0) return;
    setBatchError("");
    setProbeNotice("");
    try {
      const probes = await probeFiles.mutateAsync({ id: provider.id, files: targets });
      const byFile = new Map(probes.map((p) => [p.file, p]));
      setSelectedMap((prev) => {
        let changed = false;
        const next = new Map(prev);
        for (const [path, file] of prev) {
          const p = byFile.get(path);
          if (!p) continue;
          changed = true;
          next.set(path, {
            ...file,
            detect_outcome: p.outcome,
            detected_format: p.detected_format ?? null,
            detect_candidates: p.candidates,
          });
        }
        return changed ? next : prev;
      });
      if (remaining > 0) {
        setProbeNotice(
          probingUnprobed
            ? `Probed ${fmt(targets.length)} of ${fmt(rawTargets.length)} files (maximum ${MAX_PROBE_BATCH} per request). ${fmt(remaining)} remaining — click Probe formats again to continue.`
            : `Probed the first ${fmt(targets.length)} of ${fmt(rawTargets.length)} selected files (maximum ${MAX_PROBE_BATCH} per request). Select up to ${MAX_PROBE_BATCH} files at a time to re-probe the rest.`,
        );
      }
      const failed = probes.filter((p) => p.outcome === "error");
      if (failed.length > 0) {
        const preview = failed
          .slice(0, 5)
          .map((p) => `${p.file}: ${p.error ?? "probe error"}`)
          .join("; ");
        const extra = failed.length > 5 ? ` (+${fmt(failed.length - 5)} more)` : "";
        setBatchError(`${fmt(failed.length)} of ${fmt(probes.length)} files failed probing — ${preview}${extra}.`);
      } else {
        notify(`Probed ${fmt(probes.length)} ${probes.length === 1 ? "file" : "files"}`);
      }
    } catch (e) {
      setBatchError(mapWriteError(e).message);
    }
  }

  async function handleRemoveExclusion(pattern: string) {
    setBatchError("");
    setRemovingExclusion(pattern);
    try {
      await applyFiles.mutateAsync({
        id: provider.id,
        body: { unignore: [pattern] },
      });
      notify(`Removed exclusion ${pattern}`);
    } catch (e) {
      setBatchError(mapWriteError(e).message);
    } finally {
      setRemovingExclusion(null);
    }
  }

  async function handleSavePattern() {
    setBatchError("");
    try {
      await applyFiles.mutateAsync({
        id: provider.id,
        body: { inclusion_pattern: effectivePattern.trim() },
      });
      setPatternDraft(null);
      notify("Inclusion pattern updated (prospective only)");
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  async function handleApplyBatch() {
    if (chosen.length === 0) return;
    setBatchError("");
    const body = buildApplyFilesBody(chosen, action, manualFormats, targetBundle, bundles, feeds);
    try {
      await applyFiles.mutateAsync({ id: provider.id, body });
      notify(`Updated ${fmt(chosen.length)} ${chosen.length === 1 ? "file" : "files"}`);
      setSelectedMap(new Map());
      setBatchOpen(false);
      setRemoveConfirmed(false);
      setTargetBundle("");
      setManualFormats(new Map());
      setProbeNotice("");
    } catch (e) {
      setBatchError(mapWriteError(e).message);
    }
  }

  const hasSkipped = skippedTotal(status?.skipped) > 0;

  return (
    <div className="feed-records provider-files">
      {hasSkipped && status?.skipped && (
        <ProviderSkippedFilesSection providerId={provider.id} statusSkipped={status.skipped} />
      )}
      {(listsFiles || globEntries.length > 0) && (
        <Section title="Prospective inclusion pattern">
          {!listsFiles && (
            <Note severity="warning">
              <p>
                This provider currently serves a single file and cannot list members. Clear the pattern below to
                remove it.
              </p>
            </Note>
          )}
          {hasMultipleGlobs ? (
            <Note severity="warning" title="Multiple inclusion patterns configured">
              <p>
                This provider uses {fmt(globEntries.length)} inclusion patterns. Single-pattern editing is disabled to
                avoid dropping unrelated patterns or their feed templates.
              </p>
              <ul>
                {globEntries.map((entry) => {
                  const tpl = describeFileTemplate(entry);
                  return (
                    <li key={entry.match}>
                      <code>{escapeControl(entry.match)}</code>
                      {tpl ? ` — ${tpl}` : ""}
                    </li>
                  );
                })}
              </ul>
            </Note>
          ) : (
            <>
              <p>
                Optional single glob pattern for future discoveries. Existing feeds and bundle memberships stay
                unchanged until you remove them explicitly below.
              </p>
              {singleGlobTemplate && effectivePattern.trim() !== "" && (
                <p className="under">Saved template preserved on rename: {singleGlobTemplate}.</p>
              )}
              {singleGlobTemplate && patternDraft !== null && effectivePattern.trim() === "" && (
                <Note severity="warning" title="Clearing removes saved template">
                  <p>
                    Clearing this pattern removes its saved feed template ({singleGlobTemplate}) for future
                    discoveries. Existing feeds and bundle memberships stay unchanged.
                  </p>
                </Note>
              )}
              <InlineEdit
                dirty={patternDraft !== null && patternDraft.trim() !== currentGlob}
                cancel={() => setPatternDraft(null)}
                apply={handleSavePattern}
              >
                <label className="field">
                  <span>Inclusion pattern</span>
                  <input
                    aria-label="Inclusion pattern"
                    value={effectivePattern}
                    placeholder="e.g. domains/*.txt (empty for manual selection only)"
                    onChange={(e) => setPatternDraft(e.target.value)}
                  />
                </label>
              </InlineEdit>
            </>
          )}
        </Section>
      )}

      {effectiveExclusions.length > 0 && (
        <Section title="Effective exclusions">
          <p className="under">Paths and patterns excluded from selection on this provider.</p>
          <div className="check-history">
            <ol>
              {effectiveExclusions.map((pattern) => {
                const isGlob = hasUnescapedStar(pattern);
                return (
                  <li key={pattern}>
                    <div className="row">
                      <span>
                        <code>{escapeControl(pattern)}</code>{" "}
                        <State tone="gray">{isGlob ? "Pattern" : "Path"}</State>
                      </span>
                      <button
                        type="button"
                        className="text-link"
                        aria-label={`Remove exclusion ${pattern}`}
                        disabled={applyFiles.isPending}
                        onClick={() => void handleRemoveExclusion(pattern)}
                      >
                        {removingExclusion === pattern ? "Removing…" : "Remove"}
                      </button>
                    </div>
                  </li>
                );
              })}
            </ol>
          </div>
        </Section>
      )}

      <div className="record-tools">
        <ListSearch
          label="Search files"
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setCursorStack([]);
          }}
        />
        <button
          type="button"
          className="action secondary"
          disabled={probeFiles.isPending || (items.length === 0 && chosen.length === 0)}
          onClick={() => void handleProbeSelected()}
        >
          <ScanSearch size={15} />{" "}
          {probeFiles.isPending
            ? "Probing…"
            : probePoolCount > MAX_PROBE_BATCH
              ? `Probe formats (${MAX_PROBE_BATCH} of ${fmt(probePoolCount)})`
              : "Probe formats"}
        </button>
        {chosen.length > 0 && (
          <button
            type="button"
            className="text-link"
            aria-expanded={batchOpen}
            onClick={() => setBatchOpen((prev) => !prev)}
          >
            {fmt(chosen.length)} selected <ChevronDown size={14} />
          </button>
        )}
        {batchOpen && chosen.length > 0 && (
          <ProviderFilesBatchPanel
            chosen={chosen}
            feeds={feeds}
            bundles={bundles}
            formatOptions={formatOptions}
            action={action}
            onActionChange={(next) => {
              setAction(next);
              setRemoveConfirmed(false);
              setBatchError("");
            }}
            removeConfirmed={removeConfirmed}
            onRemoveConfirmedChange={setRemoveConfirmed}
            manualFormats={manualFormats}
            onManualFormatChange={(file, val) => {
              const next = new Map(manualFormats);
              next.set(file, val);
              setManualFormats(next);
              setBatchError("");
            }}
            targetBundle={targetBundle}
            onTargetBundleChange={setTargetBundle}
            error={batchError}
            busy={applyFiles.isPending}
            onClear={() => {
              setSelectedMap(new Map());
              setBatchOpen(false);
              setRemoveConfirmed(false);
              setBatchError("");
              setProbeNotice("");
            }}
            onApply={() => void handleApplyBatch()}
          />
        )}
      </div>

      {probeNotice && (
        <Note title="Probe batch limit">
          <p>{probeNotice}</p>
        </Note>
      )}
      {listingQuery.error && (
        <Note severity="warning" title="Could not load provider files">
          <p>{errorMessage(listingQuery.error)}</p>
        </Note>
      )}
      {batchError && !batchOpen && <Note severity="warning">{batchError}</Note>}

      <div className="grid-scroll">
        <table aria-label="Provider files" className="grid records">
          <thead>
            <tr>
              <th aria-label="Select" />
              <th>File</th>
              <th>Format</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {items.map((f) => {
              const st = fileStateLabel(f);
              const checked = selectedMap.has(f.file);
              const excludedBy = f.excluded_by ?? [];
              return (
                <tr key={f.file} aria-selected={checked || undefined}>
                  <td>
                    <input
                      type="checkbox"
                      aria-label={`Select ${f.file}`}
                      checked={checked}
                      onChange={() => toggleFile(f)}
                    />
                  </td>
                  <td>
                    <code>{escapeControl(f.file)}</code>
                    {f.feed && (
                      <div>
                        <a className="text-link" {...go.link("feeds", f.feed)}>
                          {escapeControl(f.feed)}
                        </a>
                      </div>
                    )}
                  </td>
                  <td>{fileFormatBadge(f)}</td>
                  <td>
                    <State tone={st.tone}>{st.label}</State>
                    {f.excluded && excludedBy.length > 0 && (
                      <div className="under">
                        {f.feed ? "Excluded from future selection by" : "Excluded by"}{" "}
                        {excludedBy.map(escapeControl).join(", ")}
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {listingQuery.isPending && <p className="log-empty">Loading files…</p>}
        {!listingQuery.isPending && items.length === 0 && (
          <p className="log-empty">No files discovered yet. Run Check now to fetch the listing.</p>
        )}
      </div>

      {(cursorStack.length > 0 || listingQuery.data?.next_cursor) && (
        <div className="pager">
          <button
            type="button"
            className="icon"
            aria-label="Previous files page"
            disabled={cursorStack.length === 0}
            onClick={() => setCursorStack((prev) => prev.slice(0, -1))}
          >
            <ArrowLeft size={15} />
          </button>
          <button
            type="button"
            className="icon"
            aria-label="Next files page"
            disabled={!listingQuery.data?.next_cursor}
            onClick={() => {
              const nextCursor = listingQuery.data?.next_cursor;
              if (nextCursor) setCursorStack((prev) => [...prev, nextCursor]);
            }}
          >
            <ArrowRight size={15} />
          </button>
        </div>
      )}
    </div>
  );
}

interface ProviderSettingsDraft {
  source?: SourceDraft;
  name?: string;
  enabled?: boolean;
  trigger?: TriggerDraft;
}

function asProviderDef(value: unknown, fallback: FeedProviderDef): FeedProviderDef {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    return value;
  }
  return fallback;
}

function isProviderDraftDirty(
  provider: FeedProviderDef,
  draft: ProviderSettingsDraft,
  triggerInherited = false,
): boolean {
  return (
    (draft.name !== undefined && draft.name.trim() !== (provider.name ?? "").trim()) ||
    (draft.enabled !== undefined && draft.enabled !== (provider.enabled !== false)) ||
    isTriggerDraftDirty(provider.trigger, draft.trigger, triggerInherited) ||
    Object.keys(draft.source ?? {}).length > 0
  );
}

function ProviderSettingsForm({
  provider,
  resolved,
  onReload,
}: {
  provider: FeedProviderDef & { id: string };
  resolved: ResolvedView;
  onReload: () => Promise<unknown>;
}) {
  const qc = useQueryClient();
  const { notify } = useLiveSession();
  const saveProvider = useSaveEntity("feed-providers");
  const queuesQuery = useEntities("sqs-queues");

  const liveEffective = useMemo(
    () => ({ ...provider, ...asProviderDef(resolved.effective, provider) }),
    [provider, resolved.effective],
  );
  const liveStored = useMemo(() => asProviderDef(resolved.stored, provider), [provider, resolved.stored]);

  const [editSnapshot, setEditSnapshot] = useState<{
    base: IntentBaseline<FeedProviderDef>;
    effective: FeedProviderDef;
  } | null>(null);
  const [draft, setDraft] = useState<ProviderSettingsDraft>({});
  const [saveError, setSaveError] = useState("");
  const [serverErrors, setServerErrors] = useState<Record<string, string>>({});
  const [conflict, setConflict] = useState<IntentConflict<FeedProviderDef> | null>(null);

  const activeProvider = editSnapshot?.effective ?? liveEffective;
  const activeStored = editSnapshot?.base.stored ?? liveStored;
  const triggerInherited = Boolean(activeProvider.preset && activeStored.trigger === undefined);
  const canResetTriggerToPreset = Boolean(activeProvider.preset && !triggerInherited);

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

  function updateDraft(updater: (prev: ProviderSettingsDraft) => ProviderSettingsDraft) {
    setSaveError("");
    setServerErrors({});
    const next = updater(draft);
    if (!isProviderDraftDirty(activeProvider, next, triggerInherited)) {
      setDraft({});
      setEditSnapshot(null);
      setConflict(null);
      return;
    }
    if (!editSnapshot) {
      setEditSnapshot({
        base: { stored: liveStored, revision: resolved.revision ?? null },
        effective: liveEffective,
      });
    }
    setDraft(next);
  }

  function resetForm() {
    setDraft({});
    setEditSnapshot(null);
    setConflict(null);
    setSaveError("");
    setServerErrors({});
  }

  function handleReload() {
    resetForm();
    void onReload();
    void qc.invalidateQueries({ queryKey: qk.config("feed-providers") });
  }

  async function handleSave(reviewed: IntentConflict<FeedProviderDef> | null) {
    setSaveError("");
    setServerErrors({});
    if (triggerDirty) {
      const errs = validateTriggerDraft(activeProvider.trigger, draft.trigger);
      if (Object.keys(errs).length > 0) {
        setServerErrors(errs);
        setSaveError(Object.values(errs)[0] ?? "Fix the highlighted schedule settings.");
        return;
      }
    }
    const base = editSnapshot?.base ?? { stored: liveStored, revision: resolved.revision ?? null };
    let mine: FeedProviderDef;
    try {
      mine = applySource(base.stored, draft.source ?? {});
      if (draft.name !== undefined) mine.name = draft.name.trim();
      if (draft.enabled !== undefined) mine.enabled = draft.enabled;
      if (draft.trigger?.resetToDefault) {
        delete mine.trigger;
      } else if (triggerDirty) {
        mine.trigger = buildProviderTrigger(activeProvider.trigger, draft.trigger);
      }
    } catch (e) {
      const feedback = mapWriteError(e);
      setSaveError(feedback.message);
      return;
    }
    try {
      await saveProvider.mutateAsync({
        id: provider.id,
        body: mine,
        compose: () => composeProviderSettingsSave(provider.id, base, mine, reviewed),
      });
      resetForm();
      notify("Provider saved");
    } catch (e) {
      if (e instanceof IntentConflictError) {
        setConflict((prev) => ({
          current: e.current,
          currentStored: e.currentStored as FeedProviderDef,
          currentRevision: e.currentRevision,
          fields: e.fields,
          count: (prev?.count ?? 0) + 1,
        }));
        return;
      }
      if (isIntentChangedError(e)) {
        const latest = await fetchProviderResolved(provider.id).catch(() => null);
        setConflict((prev) => ({
          current: latest ?? prev?.current ?? resolved,
          currentStored: asProviderDef(latest?.stored, prev?.currentStored ?? base.stored),
          currentRevision: latest?.revision ?? prev?.currentRevision ?? null,
          fields: prev?.fields ?? [],
          count: (prev?.count ?? 0) + 1,
        }));
        return;
      }
      const feedback = mapWriteError(e);
      if (Object.keys(feedback.fields).length > 0) {
        setServerErrors(feedback.fields);
      }
      setSaveError(feedback.message);
    }
  }

  return (
    <InlineEdit
      dirty={dirty}
      error={saveError}
      cancel={resetForm}
      apply={() => handleSave(null)}
      footerNote={
        conflict && (
          <EntityConflictBanner
            title={conflict.count > 1 ? "Feed provider changed again elsewhere" : "Feed provider changed elsewhere"}
            message={formatConflictMessage("provider", conflict.fields, conflict.count)}
            busy={saveProvider.isPending}
            onReload={handleReload}
            onOverwrite={() => void handleSave(conflict).catch((err: unknown) => setSaveError(errorMessage(err)))}
          />
        )
      }
    >
      <label className="field">
        <span>Name</span>
        <input value={name} maxLength={100} onChange={(e) => updateDraft((d) => ({ ...d, name: e.target.value }))} />
      </label>
      <Toggle label="Enabled" value={enabled} onChange={(v) => updateDraft((d) => ({ ...d, enabled: v }))} />
      <ProviderSource
        provider={activeProvider}
        draft={draft.source ?? {}}
        onChange={(source) => updateDraft((d) => ({ ...d, source }))}
      />
      <ProviderTriggerEditor
        saved={activeProvider.trigger}
        draft={draft.trigger ?? {}}
        queues={queuesQuery.data ?? []}
        onChange={(trigger) => updateDraft((d) => ({ ...d, trigger }))}
        fieldErrors={triggerFieldErrors}
        canResetToPreset={canResetTriggerToPreset}
      />
    </InlineEdit>
  );
}

function ProviderSettingsTab({ provider, go }: { provider: FeedProviderDef & { id: string }; go: Go }) {
  const { notify } = useLiveSession();
  const resolvedQuery = useProviderResolved(provider.id);
  const deleteProvider = useDeleteEntity("feed-providers");

  async function handleDelete() {
    try {
      await deleteProvider.mutateAsync(provider.id);
      notify(`Deleted provider ${provider.name || provider.id}`);
      go("providers");
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <>
      {resolvedQuery.isPending && <p data-settings-loading="true">Loading provider settings…</p>}
      {resolvedQuery.error && (
        <Note
          severity="warning"
          title="Could not load provider settings"
          action={
            <button type="button" className="text-link" onClick={() => void resolvedQuery.refetch()}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(resolvedQuery.error)}</p>
        </Note>
      )}
      {resolvedQuery.data && (
        <ProviderSettingsForm
          provider={provider}
          resolved={resolvedQuery.data}
          onReload={() => resolvedQuery.refetch()}
        />
      )}

      {!provider.system && (
        <QuickActions>
          <Action
            label="Delete provider"
            title="Delete this provider?"
            submit="Delete provider"
            danger
            deletesRecord
            icon={<Trash2 size={15} />}
            apply={handleDelete}
          >
            <p>Delete {escapeControl(provider.name || provider.id)}.</p>
          </Action>
        </QuickActions>
      )}
    </>
  );
}

export function LiveProviderInspector({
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
  const providersQuery = useEntities("feed-providers");
  const feedsQuery = useEntities("feeds");
  const bundlesQuery = useEntities("bundles");
  const modulesQuery = useDownloadModules();

  const provider = providersQuery.data?.find(
    (p): p is FeedProviderDef & { id: string } => p.id === providerId,
  );
  const check = useProviderCheck(providerId, provider?.enabled);
  const statusQuery = check.statusQuery;
  const mod = modulesQuery.data?.find((m) => m.id === provider?.module);
  const listsFiles = statusQuery.data?.lists_files ?? false;
  const allowedFormats = useMemo(
    () => moduleFormats(mod).map((value) => ({ value, label: feedFormatLabel(value) })),
    [mod],
  );

  function renderContent() {
    if (providersQuery.isPending) return <div className="tab-body"><p>Loading provider…</p></div>;
    if (providersQuery.isError && !provider) {
      return (
        <div className="tab-body">
          <Note severity="critical" title="Could not load provider">
            <p>{errorMessage(providersQuery.error)}</p>
          </Note>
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
            check={check}
            go={go}
            onOpenFiles={() => setTab("Files")}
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
            feeds={feedsQuery.data ?? []}
            bundles={bundlesQuery.data ?? []}
            listsFiles={listsFiles}
            formatOptions={allowedFormats}
            go={go}
          />
        ),
      },
      { label: "Settings", content: <ProviderSettingsTab key={provider.id} provider={provider} go={go} /> },
    ];
    return <Panels items={items} tab={tab} setTab={setTab} />;
  }

  return (
    <>
      <div className="panel-head">
        <strong>{escapeControl(provider?.name || providerId)}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">{renderContent()}</div>
    </>
  );
}
