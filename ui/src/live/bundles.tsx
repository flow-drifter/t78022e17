import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight, Layers, Plus, RefreshCw, Search, X } from "lucide-react";
import { getEntity } from "@/api/entities";
import { errorMessage, StaleEntity } from "@/api/errors";
import { JOB_KIND, useConnection, useJobReports, type JobReport } from "@/api/events";
import { client, unwrap } from "@/api/http";
import { readOrder } from "@/api/order";
import { useReferences } from "@/api/queries/core";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import {
  useBuildBundleNow,
  useBundleDetail,
  useBundleStatuses,
  useFeedFormats,
  useInfiniteBundleVersions,
  useSafetyFindingsByReference,
} from "@/api/queries/lists";
import type { BundlePurpose } from "@/api/schema";
import type {
  BundleDef,
  BundleDetail,
  BundleFeed,
  BundleStatus,
  CompiledTotals,
  Explanation,
  FeedDef,
  FormatInfo,
  Issue,
  ProfileDef,
} from "@/api/types";
import { PARTIAL_EXPLANATION, REWRITE_ORDER_UNKNOWN, validateBundleCheckInput } from "@/features/check/preview";
import { formatBytes, formatSeconds } from "@/lib/format";
import { generateEntityId } from "@/lib/ids";
import { BUNDLE_PURPOSE, BUILD_STATE, failedBuildEffect } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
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
  SettingsGroup,
  State,
  Toggle,
  type FactRow,
  type PanelItem,
} from "../../console/primitives";
import { bundlePurpose, fmt, type Go, type LinkProps, type LiveFilters, type SelectTab } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { BroadReviewNote, useBroadReview } from "./broad-review";
import {
  BUNDLE_TIER_LABEL,
  BUNDLE_TIER_OPTIONS,
  classifyBundleCheck,
  computeBundleStorage,
  findBundleConflictFields,
  formatBundleVersionLabel,
  formatDryRunSummary,
  formatStorageLine,
  formatVersionStats,
  memberTier,
  mergeBundleEdits,
  clearCreatedBundleWarnings,
  peekCreatedBundleWarnings,
  purposeHasEdgeVersions,
  sameBundleFeeds,
  storeCreatedBundleWarnings,
  type BundleTier,
} from "./bundle-helpers";
import { bundleAcceptsFormat, feedFormatLabel } from "./download-url";
import { LiveSuricataCoverage } from "./ids";
import { formatConflictMessage, isIntentChangedError } from "./intent-conflict";
import { availableFeedRuleTypes, effectiveMemberRuleTypes } from "./permanent-rule";
import { useLiveSession } from "./provider";
import { EntityConflictBanner, LiveDeleteSection } from "./references";
import { shouldSelectLiveRow } from "./resources";
import { LiveBundleSafetySection } from "./safety";
import { LiveBundleTrialCard } from "./trials";
import { mapWriteError } from "./write-feedback";

const PURPOSE_OPTIONS: { value: BundlePurpose; label: string }[] = [
  { value: "block", label: BUNDLE_PURPOSE.block?.label ?? "Block" },
  { value: "allow", label: BUNDLE_PURPOSE.allow?.label ?? "Allow" },
  { value: "reference", label: BUNDLE_PURPOSE.reference?.label ?? "Reference" },
  { value: "lookup_scope", label: BUNDLE_PURPOSE.lookup_scope?.label ?? "Lookup scope" },
  { value: "ids", label: BUNDLE_PURPOSE.ids?.label ?? "IDS" },
];

type MemberRuleType = "dns" | "ip" | "browser";

const BUILD_POLL_MS = 3000;
const MAX_SURICATA_BG_POLLS = 40;

interface BundleBuildAsk {
  id: number;
  answered: number | null;
  attempt: number | null;
  ended?: Extract<BundleBuildProgress, { state: "done" | "failed" }>;
}

type BundleBuildProgress =
  | { state: "queued" }
  | { state: "running" }
  | { state: "done"; ms: number | null }
  | { state: "failed"; error: string | null; previous: BundleDetail["previous"] };

function buildDurationMs(stats: unknown): number | null {
  if (!stats || typeof stats !== "object") return null;
  const value = (stats as Record<string, unknown>).duration_ms;
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function bundleBuildOver(ask: BundleBuildAsk, status: BundleDetail | undefined): boolean {
  if (!status || ask.answered === null || ask.attempt === null) return false;
  return readOrder(status) > ask.answered && status.attempt > ask.attempt && !status.building;
}

function evaluateBundleBuild(
  ask: BundleBuildAsk,
  report: JobReport | undefined,
  status: BundleDetail | undefined,
): BundleBuildProgress | null {
  if (ask.answered === null) return null;
  if (ask.ended) return ask.ended;
  if (status && bundleBuildOver(ask, status)) {
    if (status.status === "failed") {
      return { state: "failed", error: status.error ?? null, previous: status.previous };
    }
    return { state: "done", ms: buildDurationMs(status.stats) };
  }
  if (report?.phase === "start") {
    return { state: "running" };
  }
  return { state: "queued" };
}

function useBundleBuild(bundleId: string) {
  const qc = useQueryClient();
  const { notify } = useLiveSession();
  const buildNow = useBuildBundleNow();
  const live = useConnection() === "open";
  const [ask, setAsk] = useState<BundleBuildAsk | null>(null);
  const [error, setError] = useState("");
  const reqIdRef = useRef(0);
  const suricataPollTrackerRef = useRef<{ bundleId: string; count: number; lastUpdatedAt: number } | null>(null);

  const report = useJobReports(ask?.id ?? null, (j) => j.kind === JOB_KIND.build && j.target === bundleId).at(-1);
  const detailQuery = useBundleDetail(bundleId, (query) => {
    if (live) {
      suricataPollTrackerRef.current = null;
      return false;
    }
    if (ask !== null && ask.answered !== null && !ask.ended && !bundleBuildOver(ask, query.state.data)) {
      return BUILD_POLL_MS;
    }
    const suricataStatus = query.state.data?.suricata_rules_state?.status;
    if (suricataStatus === "building" || suricataStatus === "pending") {
      const updatedAt = query.state.dataUpdatedAt;
      if (suricataPollTrackerRef.current?.bundleId !== bundleId) {
        suricataPollTrackerRef.current = { bundleId, count: 0, lastUpdatedAt: updatedAt };
      } else if (updatedAt !== suricataPollTrackerRef.current.lastUpdatedAt) {
        suricataPollTrackerRef.current = {
          bundleId,
          count: suricataPollTrackerRef.current.count + 1,
          lastUpdatedAt: updatedAt,
        };
      }
      if (suricataPollTrackerRef.current.count >= MAX_SURICATA_BG_POLLS) {
        return false;
      }
      return BUILD_POLL_MS;
    }
    suricataPollTrackerRef.current = null;
    return false;
  });
  const detail = detailQuery.data;
  const progress = ask ? evaluateBundleBuild(ask, report, detail) : null;

  if (ask && !ask.ended && (progress?.state === "done" || progress?.state === "failed")) {
    setAsk({ ...ask, ended: progress });
  }

  const settledAskId = ask?.ended ? ask.id : null;
  useEffect(() => {
    if (settledAskId === null) return;
    void qc.invalidateQueries({ queryKey: qk.bundleStatus });
    void qc.invalidateQueries({ queryKey: qk.bundle(bundleId, "versions") });
    void qc.invalidateQueries({ queryKey: qk.bundle(bundleId, "safety") });
    void qc.invalidateQueries({ queryKey: qk.safety_findings_by_reference });
  }, [bundleId, qc, settledAskId]);

  async function requestBuild() {
    const reqId = ++reqIdRef.current;
    suricataPollTrackerRef.current = null;
    setError("");
    setAsk({ id: reqId, answered: null, attempt: null });
    try {
      const res = await buildNow.mutateAsync(bundleId);
      if (reqId !== reqIdRef.current) return;
      const answered = readOrder(res);
      setAsk((prev) => (prev?.id === reqId ? { ...prev, answered, attempt: res.attempt } : prev));
      notify("Bundle build queued");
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
    detailQuery,
    progress,
    error,
    pending: buildNow.isPending,
    requestBuild,
    dismiss,
  };
}

function bundleBuildBadge(
  status: Pick<BundleStatus, "status" | "building" | "behind_feeds" | "pattern_notice"> | undefined,
  progress?: BundleBuildProgress | null,
): {
  label: string;
  tone: string;
} {
  if (progress?.state === "queued") return { label: "Queued", tone: "blue" };
  if (progress?.state === "running") return { label: BUILD_STATE.building?.label ?? "Building", tone: "blue" };
  if (!status) return { label: "—", tone: "gray" };
  if (status.building) return { label: BUILD_STATE.building?.label ?? "Building", tone: "blue" };
  if (status.status === "failed") return { label: BUILD_STATE.failed?.label ?? "Build failed", tone: "red" };
  if (status.status === "never") return { label: BUILD_STATE.never?.label ?? "Not built yet", tone: "gray" };
  if (status.pattern_notice?.dropped) return { label: "Built with omissions", tone: "red" };
  if (status.pattern_notice) return { label: "Near pattern limit", tone: "amber" };
  if (status.behind_feeds.length > 0) return { label: "Rebuild pending", tone: "blue" };
  return { label: BUILD_STATE.ok?.label ?? "Built", tone: "green" };
}

function compiledTotalSum(totals: CompiledTotals | undefined): number {
  if (!totals) return 0;
  return (
    totals.dns_keys +
    totals.wildcard_patterns +
    totals.regex_patterns +
    totals.rich_rules +
    totals.ip_runs +
    totals.browser_rules +
    totals.suricata_signatures
  );
}

const RULE_TYPE_LABELS: Record<MemberRuleType, string> = {
  dns: "DNS",
  ip: "IP",
  browser: "Browser",
};

function memberRuleTypesSummary(
  feed: FeedDef | undefined,
  member?: Pick<BundleFeed, "rule_types" | "tier">,
  purpose?: BundlePurpose,
  formats?: readonly FormatInfo[],
): string {
  if (!feed) return "—";
  const parts: string[] = [feedFormatLabel(feed.format)];
  if (purpose === "ids") {
    parts.push(feed.modes?.suricata?.mode === "drop" ? "Suricata (dropped)" : "Suricata");
  } else {
    const active: string[] = effectiveMemberRuleTypes(feed, member, purpose, formats).map((rt) => RULE_TYPE_LABELS[rt]);
    if (feed.format === "suricata" && feed.modes?.suricata?.mode !== "drop") active.push("Suricata");
    parts.push(active.join(", ") || "No effective rules");
  }
  if ((purpose ?? "block") === "block" && member) {
    parts.push(BUNDLE_TIER_LABEL[memberTier(member)]);
  }
  if (feed.enabled === false) {
    parts.push("Disabled");
  }
  return parts.join(" · ");
}

function warningCountSuffix(count: number): string {
  if (count <= 0) return "";
  const noun = count === 1 ? "warning" : "warnings";
  return ` (${fmt(count)} ${noun})`;
}

function emptyVersionsText(purpose: BundlePurpose | undefined, hasEdgeVersions: boolean): string {
  if (hasEdgeVersions) return "No published builds recorded yet.";
  if (purpose === "reference") {
    return "Reference bundles are used for safety checks and do not publish edge versions.";
  }
  return "IDS bundles publish Suricata rules files rather than edge versions.";
}

function CreateBundlePanel({ go }: Readonly<{ go: Go }>) {
  const { notify } = useLiveSession();
  const saveBundle = useSaveEntity("bundles");
  const [generatedId, setGeneratedId] = useState(generateEntityId);
  const [name, setName] = useState("");
  const [purpose, setPurpose] = useState<BundlePurpose>("block");
  const [suricataRules, setSuricataRules] = useState(false);

  const supportsSuricata = purpose === "block" || purpose === "allow";

  async function handleCreate() {
    const trimmedName = name.trim();
    if (!trimmedName) throw new Error("Enter a bundle name.");
    try {
      const outcome = await saveBundle.mutateAsync({
        body: {
          id: generatedId,
          name: trimmedName,
          purpose,
          ...(supportsSuricata ? { suricata_rules: suricataRules } : {}),
          feeds: [],
        },
      });
      const warnings = outcome.warnings.filter((w) => w.severity === "warning");
      storeCreatedBundleWarnings(generatedId, warnings);
      notify(`Bundle ${trimmedName} created${warningCountSuffix(warnings.length)}`);
      go("bundles", generatedId);
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <PanelAction
      label="New bundle"
      icon={<Plus size={15} />}
      title="New bundle"
      submit="Create bundle"
      submitDisabled={!name.trim()}
      onOpen={() => {
        setGeneratedId(generateEntityId());
        setName("");
        setPurpose("block");
        setSuricataRules(false);
      }}
      apply={handleCreate}
    >
      <label className="field">
        <span>Name</span>
        <input value={name} maxLength={128} onChange={(e) => setName(e.target.value)} placeholder="My block bundle" />
      </label>
      <div className="field">
        <span>Purpose</span>
        <Choice
          label="Purpose"
          value={purpose}
          options={PURPOSE_OPTIONS}
          onChange={(v) => setPurpose(v as BundlePurpose)}
        />
      </div>
      {supportsSuricata && (
        <Toggle label="Generate Suricata rules archive" value={suricataRules} onChange={setSuricataRules} />
      )}
    </PanelAction>
  );
}

function asBundlePurposeFilter(value: string | undefined): "" | BundlePurpose {
  if (
    value === "block" ||
    value === "allow" ||
    value === "reference" ||
    value === "lookup_scope" ||
    value === "ids"
  ) {
    return value;
  }
  return "";
}

export function LiveBundlesPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  onSearchChange,
  filters,
  onRouteChange,
  go,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
  filters?: LiveFilters;
  onRouteChange?: (patch: { search?: string; filters?: LiveFilters }) => void;
  go: Go;
}>) {
  const bundlesQuery = useEntities("bundles");
  const statusesQuery = useBundleStatuses();
  const [localPurpose, setLocalPurpose] = useState<"" | BundlePurpose>("");
  const purposeFilter = onRouteChange ? asBundlePurposeFilter(filters?.purpose) : localPurpose;

  function setPurposeFilter(next: string) {
    const normalized = asBundlePurposeFilter(next);
    if (!onRouteChange) {
      setLocalPurpose(normalized);
      return;
    }
    const nextFilters: LiveFilters = { ...filters };
    if (!normalized) Reflect.deleteProperty(nextFilters, "purpose");
    else nextFilters.purpose = normalized;
    onRouteChange({ filters: Object.keys(nextFilters).length > 0 ? nextFilters : undefined });
  }

  const bundles = bundlesQuery.data ?? [];
  const statuses = useMemo(
    () => new Map((statusesQuery.data ?? []).map((s) => [s.bundle, s])),
    [statusesQuery.data],
  );

  const needle = search.trim().toLowerCase();
  const visible = bundles.filter((b) => {
    const p = b.purpose ?? "block";
    if (purposeFilter && p !== purposeFilter) return false;
    if (!needle) return true;
    return (b.name ?? "").toLowerCase().includes(needle) || (b.id ?? "").toLowerCase().includes(needle);
  });

  return (
    <>
      {bundlesQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load bundles">
            <p>{errorMessage(bundlesQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void bundlesQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      {statusesQuery.error && (
        <div className="log-gap" role="alert">
          <Note
            severity="warning"
            title={
              statusesQuery.data
                ? "Could not refresh bundle statuses — showing last loaded values"
                : "Could not load bundle statuses"
            }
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
      <div className="record-tools">
        <ListSearch label="Search bundles" value={search} onChange={(e) => onSearchChange(e.target.value)} />
        <Choice
          small
          label="Filter by purpose"
          value={purposeFilter}
          onChange={setPurposeFilter}
          options={[{ value: "", label: "All purposes" }, ...PURPOSE_OPTIONS]}
        />
        <CreateBundlePanel go={go} />
      </div>
      <div className="grid-scroll">
        <table aria-label="Bundles" className="grid bundles">
          <thead>
            <tr>
              <th>Bundle</th>
              <th className="col-secondary">Purpose</th>
              <th className="col-status">Status</th>
              <th className="col-secondary">Compiled</th>
              <th className="col-secondary">Feeds</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((b) => {
              const id = b.id ?? "";
              const st = statuses.get(id);
              const badge = bundleBuildBadge(st);
              const total = compiledTotalSum(st?.compiled_totals);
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
                      <Layers size={16} />
                      <span>{escapeControl(b.name || id)}</span>
                      {b.trial_profile && <State tone="blue">Trial</State>}
                    </a>
                  </td>
                  <td className="col-secondary">{BUNDLE_PURPOSE[b.purpose ?? "block"]?.label ?? escapeControl(b.purpose ?? "block")}</td>
                  <td>
                    <State tone={badge.tone}>{badge.label}</State>
                  </td>
                  <td className="col-secondary">{st ? fmt(total) : "—"}</td>
                  <td className="col-secondary">{fmt(b.feeds?.length ?? 0)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {bundlesQuery.isPending && <p className="log-empty">Loading bundles…</p>}
        {!bundlesQuery.isPending && !bundlesQuery.error && visible.length === 0 && (
          <p className="log-empty">No matching bundles.</p>
        )}
      </div>
      <footer className="live-pager">
        <output>
          Showing {fmt(visible.length)} of {fmt(bundles.length)} {bundles.length === 1 ? "bundle" : "bundles"}
        </output>
      </footer>
    </>
  );
}

function explainBuiltMessage(built: Explanation["built"]): string | null {
  if (built === "not_built") return "This bundle has not been built yet; checking current feed entries.";
  if (built === "differs") {
    return "This check uses current feed entries. The published build differs until the next build finishes.";
  }
  return null;
}

function BundleCheckName({
  bundleId,
  purpose,
  head,
  feeds,
}: Readonly<{
  bundleId: string;
  purpose: BundlePurpose;
  head: string | null | undefined;
  feeds: readonly FeedDef[];
}>) {
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [checked, setChecked] = useState<{ name: string; head: string | null | undefined; res: Explanation } | null>(
    null,
  );
  const reqIdRef = useRef(0);

  async function runCheck(e: React.SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    const cleaned = validateBundleCheckInput(input);
    if (!cleaned) {
      setError("Enter a valid domain name (such as ads.example.net) or IP address.");
      setChecked(null);
      return;
    }
    const reqId = ++reqIdRef.current;
    setBusy(true);
    setError("");
    try {
      const res = await unwrap(
        client.GET("/api/ui/v1/bundles/{id}/explain", {
          params: { path: { id: bundleId }, query: { name: cleaned, qtype: "A" } },
        }),
      );
      if (reqId !== reqIdRef.current) return;
      setChecked({ name: cleaned, head, res });
    } catch (err) {
      if (reqId !== reqIdRef.current) return;
      setError(errorMessage(err));
      setChecked(null);
    } finally {
      if (reqId === reqIdRef.current) setBusy(false);
    }
  }

  const normalizedInput = validateBundleCheckInput(input);
  const result = checked && checked.head === head && checked.name === normalizedInput ? checked.res : null;
  const builtNotice = result ? explainBuiltMessage(result.built) : null;
  const decisive = result?.matches.find((m) => m.role === "decisive");
  const matchedFeed = decisive ? feeds.find((f) => f.id === decisive.feed) : undefined;
  const badge = result ? classifyBundleCheck(result.outcome, purpose) : null;
  const extraMatches = result ? result.matches.filter((m) => m !== decisive) : [];

  return (
    <SettingsGroup title="Check a name" icon={Search}>
      <form className="profile-check" onSubmit={(e) => void runCheck(e)}>
        <input
          aria-label="Domain name"
          placeholder="ads.example.net"
          value={input}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          onChange={(e) => {
            reqIdRef.current += 1;
            setInput(e.target.value);
            setBusy(false);
            setError("");
            setChecked(null);
          }}
        />
        <button className="primary action" type="submit" disabled={busy}>
          {busy ? "Checking…" : "Check"}
        </button>
      </form>
      <output className="check-result">
        {error && <Note severity="warning">{error}</Note>}
        {result && badge && (
          <>
            <State tone={badge.tone}>{badge.label}</State>
            {badge.detail && <span> · {badge.detail}</span>}{" "}
            {explainMatchSummary(decisive, matchedFeed, result.matches.length, checked?.name ?? "", purpose)}
            {extraMatches.length > 0 && (
              <ul className="sample-list">
                {extraMatches.slice(0, 5).map((m, idx) => {
                  const feedName = feeds.find((f) => f.id === m.feed)?.name || m.feed;
                  return (
                    <li key={`${m.feed}:${m.rule}:${idx}`}>
                      <span>
                        {escapeControl(feedName)} ({escapeControl(formatExplainRole(m.role))}):{" "}
                        <code>{escapeControl(m.rule)}</code>
                      </span>
                    </li>
                  );
                })}
              </ul>
            )}
            {result.partial && <Note severity="warning">{PARTIAL_EXPLANATION}</Note>}
            {result.rewrite_order_unknown && <Note severity="warning">{REWRITE_ORDER_UNKNOWN}</Note>}
            {builtNotice && <p>{builtNotice}</p>}
          </>
        )}
      </output>
    </SettingsGroup>
  );
}

function formatExplainRole(role: unknown): string {
  if (typeof role === "string") return role;
  if (role && typeof role === "object") {
    const first = Object.keys(role)[0];
    if (first) return first;
  }
  return "matched";
}

function explainMatchSummary(
  decisive: { feed: string; rule: string } | undefined,
  matchedFeed: FeedDef | undefined,
  matchCount: number,
  checkedName: string,
  purpose: BundlePurpose,
): string {
  if (decisive) {
    const lead = purpose === "reference" ? "Matched reference rule from" : "Decisive rule from";
    return `${lead} ${escapeControl(matchedFeed?.name || decisive.feed)} (${escapeControl(decisive.rule)}).`;
  }
  if (matchCount > 0) {
    const noun = matchCount === 1 ? "rule matched" : "rules matched";
    return `${fmt(matchCount)} non-decisive ${noun} without deciding ${escapeControl(checkedName)}.`;
  }
  return `No rule in this bundle matches ${escapeControl(checkedName)}.`;
}

function CompiledTotalsSection({ totals }: Readonly<{ totals: CompiledTotals }>) {
  const rows: FactRow[] = [
    {
      label: "DNS keys",
      value: `${fmt(totals.dns_keys)} (${fmt(totals.hot_keys)} hot · ${fmt(totals.cold_keys)} cold)`,
    },
    { label: "Wildcard patterns", value: fmt(totals.wildcard_patterns) },
    { label: "Regex patterns", value: fmt(totals.regex_patterns) },
    { label: "Rich DNS rules", value: fmt(totals.rich_rules) },
    { label: "IP runs", value: fmt(totals.ip_runs) },
    { label: "Browser rules", value: fmt(totals.browser_rules) },
    { label: "Original Suricata signatures", value: fmt(totals.suricata_signatures) },
  ];
  return (
    <Section title="Compiled totals">
      <FactList rows={rows} />
    </Section>
  );
}

function BundleVersionsPanel({
  bundleId,
  purpose,
  status,
}: Readonly<{
  bundleId: string;
  purpose: BundlePurpose | undefined;
  status: Pick<BundleStatus, "status" | "error" | "failed_at" | "head"> | undefined;
}>) {
  const versionsQuery = useInfiniteBundleVersions(bundleId);
  const versions = (versionsQuery.data?.pages ?? []).flatMap((p) => p.items);
  const hasCurrent = status ? Boolean(status.head) : versions.some((v) => v.current);
  const hasEdgeVersions = purposeHasEdgeVersions(purpose);

  return (
    <>
      {(status?.status === "failed" || status?.failed_at) && (
        <Note severity="warning" title="Last build failed">
          <p>
            {status.failed_at ? <>Failed {timestamp(status.failed_at)}. </> : null}
            {status.error ? escapeControl(status.error) : "The most recent build did not publish a new version."}
          </p>
        </Note>
      )}
      {versionsQuery.isPending && versions.length === 0 && <p>Loading build history…</p>}
      {versionsQuery.error && versions.length === 0 && (
        <Note
          severity="warning"
          title="Could not load build history"
          action={
            <button type="button" className="text-link" onClick={() => void versionsQuery.refetch()}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(versionsQuery.error)}</p>
        </Note>
      )}
      {!versionsQuery.isPending && !versionsQuery.error && versions.length === 0 && (
        <p className="muted">{emptyVersionsText(purpose, hasEdgeVersions)}</p>
      )}
      {versions.length > 0 && (
        <Section title="Published builds">
          {hasEdgeVersions && !hasCurrent && (
            <Note title="No active head">
              <p>Retained versions are listed below, but none is currently published as the active bundle head.</p>
            </Note>
          )}
          <div className="check-history">
            <ol>
              {versions.map((v) => {
                const statsText = formatVersionStats(v.stats);
                return (
                  <li key={v.head}>
                    <div className="row">
                      <code>
                        {escapeControl(v.head.slice(0, 16))}
                        {v.current ? " (current)" : ""}
                      </code>
                      <span>{v.published_at ? timestamp(v.published_at) : "—"}</span>
                    </div>
                    {(statsText || v.last_used_at) && (
                      <div className="under">
                        {statsText}
                        {statsText && v.last_used_at ? " · " : null}
                        {v.last_used_at ? <>Last used {timestamp(v.last_used_at)}</> : null}
                      </div>
                    )}
                  </li>
                );
              })}
            </ol>
          </div>
          {versionsQuery.error && (
            <Note
              severity="warning"
              title="Could not load more build history"
              action={
                <button
                  type="button"
                  className="text-link"
                  disabled={versionsQuery.isFetching}
                  onClick={() => {
                    if (versionsQuery.isFetchNextPageError) void versionsQuery.fetchNextPage();
                    else void versionsQuery.refetch();
                  }}
                >
                  Retry
                </button>
              }
            >
              <p>{errorMessage(versionsQuery.error)}</p>
            </Note>
          )}
          {versionsQuery.hasNextPage && (
            <div className="live-banner-actions">
              <button
                type="button"
                className="action secondary"
                disabled={versionsQuery.isFetching}
                onClick={() => void versionsQuery.fetchNextPage()}
              >
                {versionsQuery.isFetchingNextPage ? "Loading more…" : "Load more"}
              </button>
            </div>
          )}
        </Section>
      )}
    </>
  );
}

interface BundleSettingsDraft {
  base: BundleDef & { id: string };
  name?: string;
  hotMaxMib?: string;
  patternBudget?: string;
  suricataRules?: boolean;
  feeds?: BundleFeed[];
  rememberedMembers: Record<string, BundleFeed>;
}

interface BundleConflictState {
  current: BundleDef & { id: string };
  fields: string[];
  count: number;
}

function BundleMemberRow({
  feed,
  member,
  purpose,
  formats,
  supportsMemoryCap,
  onToggleMember,
  onToggleRuleType,
  onTierChange,
}: Readonly<{
  feed: FeedDef & { id: string };
  member: BundleFeed | undefined;
  purpose: BundlePurpose | undefined;
  formats?: readonly FormatInfo[];
  supportsMemoryCap: boolean;
  onToggleMember: () => void;
  onToggleRuleType: (rt: MemberRuleType) => void;
  onTierChange: (tier: BundleTier) => void;
}>) {
  const fid = feed.id;
  const availableTypes = availableFeedRuleTypes(feed, purpose, formats);
  const selectedTypes = member?.rule_types ?? availableTypes;
  const effectiveTypes = member ? effectiveMemberRuleTypes(feed, member, purpose, formats) : [];
  const isDisabled = feed.enabled === false;
  const emptyEffective = Boolean(member && purpose !== "ids" && effectiveTypes.length === 0);

  return (
    <div className="inherited-field">
      <label className="row">
        <input type="checkbox" checked={Boolean(member)} onChange={onToggleMember} />
        <span>
          {escapeControl(feed.name || fid)}{" "}
          {isDisabled && <State tone="gray">Disabled</State>}{" "}
          <small className="muted">({memberRuleTypesSummary(feed, member, purpose, formats)})</small>
        </span>
      </label>
      {member && isDisabled && (
        <small className="muted">This feed is disabled; its entries are omitted until re-enabled.</small>
      )}
      {member && purpose !== "ids" && availableTypes.length > 0 && (
        <div className="chips">
          {availableTypes.map((rt) => (
            <label key={rt} className="row">
              <input
                type="checkbox"
                checked={selectedTypes.includes(rt)}
                onChange={() => onToggleRuleType(rt)}
                aria-label={`${feed.name || fid}: ${rt}`}
              />
              <span>{RULE_TYPE_LABELS[rt]}</span>
            </label>
          ))}
        </div>
      )}
      {emptyEffective && (
        <small role="alert">
          No effective rules from this feed will enter this bundle (check feed storage modes or selected rule types).
        </small>
      )}
      {member && supportsMemoryCap && (
        <div className="field">
          <Choice
            small
            label={`${feed.name || fid}: storage tier`}
            value={memberTier(member)}
            options={BUNDLE_TIER_OPTIONS}
            onChange={(val) => onTierChange(val as BundleTier)}
          />
        </div>
      )}
    </div>
  );
}

function BundleWarningsNote({
  warnings,
  onDismiss,
}: Readonly<{
  warnings: readonly Issue[];
  onDismiss: () => void;
}>) {
  if (warnings.length === 0) return null;
  return (
    <Note
      severity="warning"
      title={warnings.length === 1 ? "Saved with 1 warning" : `Saved with ${fmt(warnings.length)} warnings`}
      action={
        <button type="button" className="text-link" onClick={onDismiss}>
          Dismiss
        </button>
      }
    >
      <ul>
        {warnings.map((w, idx) => (
          <li key={`${w.code}:${w.field ?? ""}:${idx}`}>{escapeControl(w.message)}</li>
        ))}
      </ul>
    </Note>
  );
}

function BundleSettingsPanel({
  bundle,
  feeds,
  formats,
  feedsError,
  onRetryFeeds,
  warnings,
  onWarnings,
  go,
}: Readonly<{
  bundle: BundleDef & { id: string };
  feeds: readonly FeedDef[];
  formats?: readonly FormatInfo[];
  feedsError: unknown;
  onRetryFeeds: () => void;
  warnings: readonly Issue[];
  onWarnings: (next: Issue[]) => void;
  go: Go;
}>) {
  const qc = useQueryClient();
  const { notify } = useLiveSession();
  const saveBundle = useSaveEntity("bundles");
  const deleteBundle = useDeleteEntity("bundles");
  const refsQuery = useReferences("bundle", bundle.id);

  const [draft, setDraft] = useState<BundleSettingsDraft | null>(null);
  const [conflict, setConflict] = useState<BundleConflictState | null>(null);
  const [saveError, setSaveError] = useState("");
  const broad = useBroadReview();
  const base = draft?.base ?? bundle;
  const savedFeeds = base.feeds ?? [];

  const name = draft?.name ?? base.name ?? "";
  const patternBudget = draft?.patternBudget ?? String(base.pattern_budget_mib ?? "");
  const hotMaxMib = draft?.hotMaxMib ?? (base.hot_max_mib == null ? "" : String(base.hot_max_mib));
  const suricataRules = draft?.suricataRules ?? Boolean(base.suricata_rules);
  const currentFeeds = draft?.feeds ?? savedFeeds;

  const externallyChanged = Boolean(
    draft && !conflict && bundle.revision && draft.base.revision && bundle.revision !== draft.base.revision,
  );
  const dirty =
    draft !== null &&
    (name.trim() !== (base.name ?? "").trim() ||
      patternBudget !== String(base.pattern_budget_mib ?? "") ||
      hotMaxMib !== (base.hot_max_mib == null ? "" : String(base.hot_max_mib)) ||
      suricataRules !== Boolean(base.suricata_rules) ||
      !sameBundleFeeds(currentFeeds, savedFeeds));

  const compatibleFeeds = feeds.filter(
    (f): f is FeedDef & { id: string } => Boolean(f.id && bundleAcceptsFormat(bundle.purpose, f.format ?? "adblock")),
  );
  const supportsSuricata = (bundle.purpose ?? "block") === "block" || bundle.purpose === "allow";
  const supportsMemoryCap = (bundle.purpose ?? "block") === "block";

  function resetDraft() {
    setDraft(null);
    setConflict(null);
    setSaveError("");
  }

  function patchDraft(update: (prev: BundleSettingsDraft) => BundleSettingsDraft) {
    setSaveError("");
    setDraft((prev) =>
      update(
        prev ?? {
          base: bundle,
          rememberedMembers: Object.fromEntries(
            (bundle.feeds ?? [])
              .filter((m): m is BundleFeed & { feed: string } => Boolean(m.feed))
              .map((m) => [m.feed, { ...m }]),
          ),
        },
      ),
    );
  }

  function toggleMember(feedId: string) {
    patchDraft((prev) => {
      const cur = prev.feeds ?? prev.base.feeds ?? [];
      const existing = cur.find((m) => m.feed === feedId);
      if (existing) {
        return {
          ...prev,
          rememberedMembers: { ...prev.rememberedMembers, [feedId]: { ...existing } },
          feeds: cur.filter((m) => m.feed !== feedId),
        };
      }
      const restored = prev.rememberedMembers[feedId];
      return {
        ...prev,
        feeds: [...cur, restored ? { ...restored } : { feed: feedId }],
      };
    });
  }

  function toggleMemberRuleType(feed: FeedDef & { id: string }, rt: MemberRuleType) {
    const available = availableFeedRuleTypes(feed, bundle.purpose, formats);
    patchDraft((prev) => {
      const cur = prev.feeds ?? prev.base.feeds ?? [];
      const next = cur.map((m) => {
        if (m.feed !== feed.id) return m;
        const active = new Set<MemberRuleType>(
          m.rule_types && m.rule_types.length > 0 ? (m.rule_types as MemberRuleType[]) : available,
        );
        if (active.has(rt)) active.delete(rt);
        else active.add(rt);
        const list = available.filter((x) => active.has(x));
        if (list.length === 0) return m;
        if (list.length === available.length) {
          const nextMember: BundleFeed = { ...m };
          delete nextMember.rule_types;
          return nextMember;
        }
        return { ...m, rule_types: list };
      });
      return { ...prev, feeds: next };
    });
  }

  function setMemberTier(feedId: string, tier: BundleTier) {
    patchDraft((prev) => {
      const cur = prev.feeds ?? prev.base.feeds ?? [];
      const next = cur.map((m) => (m.feed === feedId ? { ...m, tier } : m));
      return { ...prev, feeds: next };
    });
  }

  const parsedCap = hotMaxMib.trim() === "" ? null : Number(hotMaxMib);
  const parsedBudget = draft?.patternBudget === undefined ? undefined : Number(patternBudget);

  function validateDraft() {
    if (parsedCap !== null && (!Number.isInteger(parsedCap) || parsedCap < 1 || parsedCap > 65536)) {
      throw new Error("Memory cap must be a whole number between 1 and 65536 MiB.");
    }
    if (parsedBudget !== undefined && (!Number.isInteger(parsedBudget) || parsedBudget < 1 || parsedBudget > 1024)) {
      throw new Error("Pattern budget must be a whole number between 1 and 1024 MiB.");
    }
  }

  function buildDraftBody(): BundleDef {
    const safeCap = Number.isFinite(parsedCap) ? parsedCap : null;
    return {
      ...base,
      name: name.trim(),
      ...(parsedBudget !== undefined ? { pattern_budget_mib: parsedBudget } : {}),
      ...(supportsMemoryCap ? { hot_max_mib: safeCap } : {}),
      ...(supportsSuricata ? { suricata_rules: suricataRules } : {}),
      feeds: currentFeeds,
    };
  }

  /** What a save sends (over a conflicting change: `over`), and core's review of exactly that. */
  function composeSave(over: BundleConflictState | null) {
    const mine = buildDraftBody();
    const saveBase = over ? over.current : base;
    const body = over ? mergeBundleEdits(base, mine, over.current, supportsMemoryCap, supportsSuricata) : mine;
    const reviewed = [saveBase.revision, JSON.stringify(body)];
    return { saveBase, body, reviewed, review: broad.reviewOf(reviewed) };
  }

  async function saveWithBase(reviewedConflict: BundleConflictState | null) {
    setSaveError("");
    validateDraft();
    const { saveBase: effectiveBase, body, reviewed, review } = composeSave(reviewedConflict);
    try {
      const outcome = await saveBundle.mutateAsync({
        id: bundle.id,
        body,
        base: effectiveBase,
        flags: review ? undefined : { review_broad: true },
      });
      resetDraft();
      const warnIssues = outcome.warnings.filter((w) => w.severity === "warning");
      onWarnings(warnIssues);
      notify(`Bundle saved${warningCountSuffix(warnIssues.length)}`);
    } catch (e) {
      broad.take(e, reviewed);
      if (e instanceof StaleEntity || isIntentChangedError(e)) {
        const latestRaw =
          e instanceof StaleEntity && e.current && typeof e.current === "object"
            ? (e.current as BundleDef)
            : await getEntity("bundles", bundle.id).catch(() => bundle);
        const latest: BundleDef & { id: string } = { ...latestRaw, id: bundle.id };
        const fields = findBundleConflictFields(effectiveBase, body, latest, supportsMemoryCap, supportsSuricata);
        setConflict((prev) => ({
          current: latest,
          fields,
          count: (prev?.count ?? 0) + 1,
        }));
        void qc.invalidateQueries({ queryKey: qk.config("bundles") });
        return;
      }
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  async function handleDelete() {
    try {
      await deleteBundle.mutateAsync(bundle.id);
      notify(`Deleted ${bundle.name || bundle.id}`);
      go("bundles");
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  const effectiveConflict =
    conflict ??
    (externallyChanged
      ? {
          current: bundle,
          fields: findBundleConflictFields(base, buildDraftBody(), bundle, supportsMemoryCap, supportsSuricata),
          count: 1,
        }
      : null);

  const review = dirty ? composeSave(effectiveConflict).review : null;

  let memberFeedsContent: ReactNode;
  if (feedsError != null) {
    memberFeedsContent = (
      <Note
        severity="warning"
        title="Could not load feeds"
        action={
          <button type="button" className="text-link" onClick={onRetryFeeds}>
            Retry
          </button>
        }
      >
        <p>{errorMessage(feedsError)}. Retry loading feeds before changing bundle membership.</p>
      </Note>
    );
  } else if (compatibleFeeds.length === 0) {
    memberFeedsContent = <p className="muted">No compatible feeds available.</p>;
  } else {
    memberFeedsContent = compatibleFeeds.map((f) => {
      const member = currentFeeds.find((m) => m.feed === f.id);
      return (
        <BundleMemberRow
          key={f.id}
          feed={f}
          member={member}
          purpose={bundle.purpose}
          formats={formats}
          supportsMemoryCap={supportsMemoryCap}
          onToggleMember={() => toggleMember(f.id)}
          onToggleRuleType={(rt) => toggleMemberRuleType(f, rt)}
          onTierChange={(tier) => setMemberTier(f.id, tier)}
        />
      );
    });
  }

  return (
    <>
      <BundleWarningsNote warnings={warnings} onDismiss={() => onWarnings([])} />
      <InlineEdit
        dirty={dirty}
        submit={review ? "Save anyway" : undefined}
        submitDisabled={Boolean(effectiveConflict)}
        error={saveError}
        cancel={resetDraft}
        saving={saveBundle.isPending}
        apply={() => saveWithBase(null)}
        footerNote={
          <>
            <BroadReviewNote
              review={review}
              feedName={(id) => feeds.find((f) => f.id === id)?.name ?? id}
            />
            {effectiveConflict && (
              <EntityConflictBanner
                title={effectiveConflict.count > 1 ? "Bundle changed again elsewhere" : "Bundle changed elsewhere"}
                message={formatConflictMessage("bundle", effectiveConflict.fields, effectiveConflict.count)}
                busy={saveBundle.isPending}
                onReload={() => {
                  resetDraft();
                  void qc.invalidateQueries({ queryKey: qk.config("bundles") });
                }}
                onOverwrite={() =>
                  void saveWithBase(effectiveConflict).catch((err: unknown) => setSaveError(errorMessage(err)))
                }
              />
            )}
          </>
        }
      >
        <label className="field">
          <span>Name</span>
          <input value={name} maxLength={128} onChange={(e) => patchDraft((d) => ({ ...d, name: e.target.value }))} />
        </label>
        {supportsMemoryCap && (
          <label className="field">
            <span>Memory cap (MiB)</span>
            <input
              type="number"
              min={1}
              max={65536}
              step={1}
              value={hotMaxMib}
              placeholder="No cap"
              onChange={(e) => patchDraft((d) => ({ ...d, hotMaxMib: e.target.value }))}
            />
            <small>
              Governs <strong>Auto</strong> feeds. Feeds set to <strong>Hot</strong> (default) always stay in memory,
              and <strong>Cold</strong> feeds always stay on disk. When the names don’t all fit, Auto feeds fill 95% of
              the cap, which leaves room for new names.
            </small>
          </label>
        )}
        {supportsSuricata && (
          <Toggle
            label="Generate Suricata rules archive"
            value={suricataRules}
            onChange={(v) => patchDraft((d) => ({ ...d, suricataRules: v }))}
          />
        )}
        {bundle.purpose !== "ids" && (
          <details>
            <summary>Pattern budget</summary>
            <label className="field">
              <span>Pattern budget (MiB)</span>
              <input type="number" min={1} max={1024} step={1} value={patternBudget}
                onChange={(e) => patchDraft((d) => ({ ...d, patternBudget: e.target.value }))} />
              <small>Rebuilds this bundle from stored rules. Gateway memory limits stay unchanged.</small>
            </label>
          </details>
        )}
        <Section title="Member feeds">{memberFeedsContent}</Section>
      </InlineEdit>

      <LiveDeleteSection
        noun="bundle"
        name={bundle.name || bundle.id}
        references={refsQuery.data}
        referencesPending={refsQuery.isPending}
        referencesError={refsQuery.isError}
        onRetryReferences={() => void refsQuery.refetch()}
        disabledReason={bundle.system ? "Built-in system bundles cannot be deleted." : undefined}
        onDelete={handleDelete}
      />
    </>
  );
}

function BundleBuildStatusNote({
  progress,
  onDismiss,
}: Readonly<{
  progress: BundleBuildProgress;
  onDismiss: () => void;
}>) {
  const dismissButton = (
    <button type="button" className="text-link" onClick={onDismiss}>
      Dismiss
    </button>
  );

  let note: ReactNode;
  if (progress.state === "queued") {
    note = (
      <Note title="Build queued">
        <p>Build request accepted and waiting for its turn.</p>
      </Note>
    );
  } else if (progress.state === "running") {
    note = (
      <Note title="Build in progress">
        <p>Building this bundle now.</p>
      </Note>
    );
  } else if (progress.state === "failed") {
    note = (
      <Note severity="critical" title="Build failed" action={dismissButton}>
        <p>{progress.error ? escapeControl(progress.error) : "The requested bundle build failed."}</p>
        <p>{failedBuildEffect(progress.previous)}</p>
      </Note>
    );
  } else {
    const took = progress.ms === null ? "" : ` in ${formatSeconds(progress.ms / 1000)}`;
    note = (
      <Note title="Build finished" action={dismissButton}>
        <p>Bundle build completed{took}.</p>
      </Note>
    );
  }

  return (
    <output style={{ display: "block" }} aria-label="Bundle build status">
      {note}
    </output>
  );
}

function buildBundleDetailRows(
  bundle: BundleDef & { id: string },
  effectiveStatus: BundleStatus | undefined,
  storage: ReturnType<typeof computeBundleStorage>,
  isBlock: boolean,
): FactRow[] {
  const rows: FactRow[] = [
    { label: "ID", value: escapeControl(bundle.id) },
    { label: "Feeds", value: fmt(bundle.feeds?.length ?? 0) },
    { label: "Version", value: formatBundleVersionLabel(bundle.purpose, effectiveStatus?.head) },
    { label: "Last built", value: effectiveStatus?.built_at ? relativeTime(effectiveStatus.built_at) : "—" },
  ];
  if (effectiveStatus?.failed_at) {
    rows.push({ label: "Last failed", value: timestamp(effectiveStatus.failed_at) });
  }
  if (storage?.totalMemBytes != null) {
    rows.push({ label: "Memory per gateway", value: formatBytes(storage.totalMemBytes) });
  }
  if (isBlock && storage) {
    rows.push({ label: "Storage breakdown", value: formatStorageLine(storage) });
  }
  if (isBlock) {
    rows.push({
      label: "Memory cap",
      value: bundle.hot_max_mib != null ? `${fmt(bundle.hot_max_mib)} MiB` : "No cap",
    });
  }
  if (bundle.revision) {
    rows.push({ label: "Revision", value: escapeControl(bundle.revision.slice(0, 16)) });
  }
  return rows;
}

function shouldShowSuricataLink(
  bundle: BundleDef,
  detail: BundleDetail | undefined,
  isBlock: boolean,
): boolean {
  return Boolean(
    bundle.suricata_rules ||
      detail?.suricata_rules_file ||
      detail?.rules_file ||
      bundle.purpose === "ids" ||
      isBlock ||
      bundle.purpose === "allow",
  );
}

function PatternNotice({
  bundle, notice, alertId, building, go,
}: Readonly<{
  bundle: BundleDef & { id: string };
  notice: NonNullable<BundleStatus["pattern_notice"]>;
  alertId: BundleDetail["pattern_alert_id"];
  building: boolean;
  go: Go;
}>) {
  const save = useSaveEntity("bundles");
  const { notify } = useLiveSession();
  const budget = notice.recommended_mib;
  const pending = bundle.pattern_budget_mib !== notice.budget_mib;
  const noun = notice.dropped === 1 ? "pattern" : "patterns";
  const title = notice.dropped
    ? `${fmt(notice.dropped)} ${noun} left out of the build`
    : `Patterns use ${notice.used_percent.toFixed(1)}% of their allowance`;
  async function apply() {
    if (!budget) return;
    try {
      const result = await save.mutateAsync({
        id: bundle.id, base: bundle, body: { ...bundle, pattern_budget_mib: budget },
      });
      notify(`Pattern budget saved${warningCountSuffix(result.warnings.length)}`);
    } catch (error) {
      notify(mapWriteError(error).message);
    }
  }
  return (
    <Note severity={notice.dropped ? "critical" : "warning"} title={title}
      action={alertId != null && <a className="text-link" {...go.link("alerts", String(alertId))}>View alert <ArrowUpRight size={14} /></a>}>
      <p>{notice.dropped ? "These rules can’t match." : "If feeds grow, some rules may be left out."}</p>
      {pending && <p>Budget changed. Waiting for the next build.</p>}
      {!pending && budget == null && (
        <p>Review the member feeds in Settings to reduce the number of patterns.</p>
      )}
      {!pending && budget != null && (
        <button type="button" className="text-link" disabled={building || save.isPending} onClick={() => void apply()}>
          Use {fmt(budget)} MiB and rebuild
        </button>
      )}
    </Note>
  );
}

function BundleOverviewTab({
  bundle,
  detail,
  detailError,
  status,
  build,
  feeds,
  formats,
  bundles,
  profiles,
  warnings,
  onDismissWarnings,
  go,
}: Readonly<{
  bundle: BundleDef & { id: string };
  detail: BundleDetail | undefined;
  detailError: unknown;
  status: BundleStatus | undefined;
  build: ReturnType<typeof useBundleBuild>;
  feeds: readonly FeedDef[];
  formats?: readonly FormatInfo[];
  bundles: readonly BundleDef[];
  profiles: readonly ProfileDef[];
  warnings: readonly Issue[];
  onDismissWarnings: () => void;
  go: Go;
}>) {
  const isReference = bundle.purpose === "reference";
  const isBlock = (bundle.purpose ?? "block") === "block";
  const refFindingsQuery = useSafetyFindingsByReference(isReference);

  const effectiveStatus = detail ?? status;
  const badge = bundleBuildBadge(effectiveStatus, build.progress);
  const storage = computeBundleStorage(detail);
  const dryRunInfo = detail?.dry_run ? formatDryRunSummary(detail.dry_run) : null;
  const behindFeeds = effectiveStatus?.behind_feeds ?? [];
  const earlierParserFeeds = effectiveStatus?.earlier_parser_feeds ?? [];
  const memberFeeds = (bundle.feeds ?? [])
    .filter((m): m is typeof m & { feed: string } => Boolean(m.feed))
    .map((m) => ({
      member: m,
      feed: feeds.find((f) => f.id === m.feed),
    }));
  const trialingProfiles = profiles.filter((p): p is ProfileDef & { id: string } =>
    Boolean(p.id && (p.trial_bundles ?? []).includes(bundle.id)),
  );
  const refSummary = isReference ? (refFindingsQuery.data ?? []).find((r) => r.bundle === bundle.id) : undefined;
  const showLastBuildError = Boolean(effectiveStatus?.error) && build.progress?.state !== "failed";
  const showSuricataLink = shouldShowSuricataLink(bundle, detail, isBlock);
  const detailRows = buildBundleDetailRows(bundle, effectiveStatus, storage, isBlock);

  return (
    <>
      <Identity icon={<Layers size={22} />} title={`${bundlePurpose(bundle.purpose)} bundle`}>
        <State tone={badge.tone}>{badge.label}</State>
        <span> · {escapeControl(bundle.name || bundle.id)}</span>
        {effectiveStatus?.built_at && <span> · {relativeTime(effectiveStatus.built_at)}</span>}
      </Identity>

      {effectiveStatus?.pattern_notice && (
        <PatternNotice bundle={bundle} notice={effectiveStatus.pattern_notice} alertId={detail?.pattern_alert_id}
          building={effectiveStatus.building} go={go} />
      )}
      <BundleWarningsNote warnings={warnings} onDismiss={onDismissWarnings} />

      {detailError != null && (
        <Note
          severity="warning"
          title={detail ? "Could not refresh live bundle status" : "Could not load live bundle status"}
          action={
            <button type="button" className="text-link" onClick={() => void build.detailQuery.refetch()}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(detailError)}</p>
        </Note>
      )}

      {build.error && (
        <div role="alert">
          <Note
            severity="warning"
            title="Could not start build"
            action={
              <button type="button" className="text-link" onClick={build.dismiss}>
                Dismiss
              </button>
            }
          >
            <p>{build.error}</p>
          </Note>
        </div>
      )}

      {build.progress && <BundleBuildStatusNote progress={build.progress} onDismiss={build.dismiss} />}

      {showLastBuildError && effectiveStatus?.error && (
        <Note severity="warning" title="Last build error">
          <p>
            {effectiveStatus.failed_at ? <>Failed {timestamp(effectiveStatus.failed_at)}: </> : null}
            {escapeControl(effectiveStatus.error)}
          </p>
          {detail && <p>{failedBuildEffect(detail.previous)}</p>}
        </Note>
      )}

      {dryRunInfo && (
        <Note severity={dryRunInfo.tone === "red" ? "warning" : undefined} title={dryRunInfo.title}>
          <p>{dryRunInfo.body}</p>
        </Note>
      )}

      {behindFeeds.length > 0 && (
        <Note severity="warning" title="Rebuild pending">
          <p>Newer entries waiting from: {behindFeeds.map(escapeControl).join(", ")}.</p>
        </Note>
      )}

      {earlierParserFeeds.length > 0 && (
        <Note title="Some feeds are as an earlier Picket version read them">
          <p>
            {earlierParserFeeds.map((id, i) => (
              <span key={id}>
                {i > 0 && ", "}
                <a className="text-link" {...go.link("feeds", id)}>
                  {escapeControl(id)}
                </a>
              </span>
            ))}
            . Each feed&apos;s page says what it waits for.
          </p>
        </Note>
      )}

      {/* Keep "Bundle details" and "Version" fact row intact for live-core E2E verification. */}
      <Section title="Bundle details">
        <FactList rows={detailRows} />
        {showSuricataLink && (
          <a className="text-link" {...go.link("ids", bundle.id)}>
            IDS integration <ArrowUpRight size={14} />
          </a>
        )}
      </Section>

      {effectiveStatus && <CompiledTotalsSection totals={effectiveStatus.compiled_totals} />}

      {!isReference && (
        <QuickActions>
          <ActionHint
            hint={
              effectiveStatus?.building
                ? "A build is already running or queued. Request another build to run after it finishes."
                : "Rebuild this bundle using its current source feeds."
            }
          >
            <button
              type="button"
              className="action secondary"
              disabled={build.pending}
              onClick={() => void build.requestBuild()}
            >
              <RefreshCw /> Build now
            </button>
          </ActionHint>
        </QuickActions>
      )}

      {trialingProfiles.map((profile) => (
        <LiveBundleTrialCard
          key={`${bundle.id}:${profile.id}`}
          profile={profile}
          bundle={bundle}
          bundles={bundles}
          profiles={profiles}
          go={go}
          onDone={(outcome) => {
            if (outcome.deleted) go("bundles");
          }}
        />
      ))}

      {bundle.purpose !== "ids" && (
        <BundleCheckName
          bundleId={bundle.id}
          purpose={bundle.purpose ?? "block"}
          head={effectiveStatus?.head}
          feeds={feeds}
        />
      )}

      <Section title="Member feeds">
        {memberFeeds.length === 0 ? (
          <p className="muted">No feeds assigned.</p>
        ) : (
          memberFeeds.map(({ member, feed }) => (
            <LinkRow
              key={member.feed}
              go={go}
              page="feeds"
              id={member.feed}
              label={escapeControl(feed?.name || member.feed)}
              meta={memberRuleTypesSummary(feed, member, bundle.purpose, formats)}
            />
          ))
        )}
      </Section>

      {refSummary && (
        <Section title="Feeds checked against this reference">
          <FactList
            rows={[
              { label: "Checked feeds", value: fmt(refSummary.checked_feeds.length) },
              { label: "Unassigned feeds", value: fmt(refSummary.unassigned_feeds?.length ?? 0) },
              { label: "Open findings", value: fmt(refSummary.open_findings) },
            ]}
          />
          {refSummary.checked_feeds.map((fid) => {
            const f = feeds.find((item) => item.id === fid);
            return (
              <LinkRow
                key={fid}
                go={go}
                page="feeds"
                id={fid}
                label={escapeControl(f?.name || fid)}
                meta={refSummary.unassigned_feeds?.includes(fid) ? "Unassigned" : "Block bundle"}
              />
            );
          })}
        </Section>
      )}

      <LiveBundleSafetySection bundle={bundle} detail={detail} go={go} />
    </>
  );
}

function BundleCoverageTab({
  bundleId,
  detail,
  detailPending,
  detailError,
  onRetryDetail,
  go,
}: Readonly<{
  bundleId: string;
  detail: BundleDetail | undefined;
  detailPending: boolean;
  detailError: unknown;
  onRetryDetail: () => void;
  go: Go;
}>) {
  const state = detail?.suricata_rules_state;
  const hasPublished = Boolean(detail?.suricata_rules_file && (state?.status === "ready" || state?.written_at));
  if (hasPublished) {
    const rebuilding = state?.status === "building" || state?.status === "pending";
    return (
      <>
        {detailError != null && (
          <Note
            severity="warning"
            title="Could not refresh Suricata archive status"
            action={
              <button type="button" className="text-link" onClick={onRetryDetail}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(detailError)}</p>
          </Note>
        )}
        {rebuilding && (
          <Note title="Rebuilding Suricata archive…">
            <p>Showing coverage for the previous published archive until the rebuild finishes.</p>
          </Note>
        )}
        <LiveSuricataCoverage bundleId={bundleId} knownRevision={state?.revision ?? null} go={go} />
      </>
    );
  }
  if (detailPending && !detail) {
    return <p>Loading Suricata archive status…</p>;
  }
  if (detailError != null && !detail) {
    return (
      <Note
        severity="warning"
        title="Could not load Suricata archive status"
        action={
          <button type="button" className="text-link" onClick={onRetryDetail}>
            Retry
          </button>
        }
      >
        <p>{errorMessage(detailError)}</p>
      </Note>
    );
  }
  if (state?.status === "building" || state?.status === "pending") {
    return (
      <Note title="Building the first archive…">
        <p>Coverage evidence will appear once the Suricata archive finishes building.</p>
      </Note>
    );
  }
  const failed = state?.status === "failed";
  return (
    <Note
      severity={failed ? "warning" : undefined}
      title={failed ? "Suricata build failed" : "Suricata archive not published yet"}
    >
      <p>
        {state?.error
          ? escapeControl(state.error)
          : "Coverage evidence will appear once the Suricata archive finishes building."}
      </p>
    </Note>
  );
}

export function LiveBundleInspector({
  bundleId,
  tab,
  setTab,
  go,
  dismiss,
}: Readonly<{
  bundleId: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}>) {
  const bundlesQuery = useEntities("bundles");
  const feedsQuery = useEntities("feeds");
  const formatsQuery = useFeedFormats();
  const profilesQuery = useEntities("profiles");
  const statusesQuery = useBundleStatuses();
  const build = useBundleBuild(bundleId);
  const detailQuery = build.detailQuery;

  const bundles = bundlesQuery.data ?? [];
  const bundle = bundles.find((b): b is BundleDef & { id: string } => b.id === bundleId);
  const status = statusesQuery.data?.find((s) => s.bundle === bundleId);
  const detail = detailQuery.data;
  const [warningsState, setWarningsState] = useState<{ bundleId: string; items: Issue[] } | null>(null);
  const activeWarnings =
    warningsState?.bundleId === bundleId ? warningsState.items : peekCreatedBundleWarnings(bundleId);

  function setBundleWarnings(targetId: string, items: Issue[]) {
    clearCreatedBundleWarnings(targetId);
    setWarningsState({ bundleId: targetId, items });
  }

  function renderContent() {
    if (bundlesQuery.isPending) return <div className="tab-body"><p data-settings-loading="true">Loading bundle…</p></div>;
    if (bundlesQuery.isError && !bundle) {
      return (
        <div className="tab-body">
          <Note severity="critical" title="Could not load bundle">
            <p>{errorMessage(bundlesQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void bundlesQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      );
    }
    if (!bundle) {
      return (
        <div className="tab-body">
          <Note severity="warning" title="Bundle not found">
            <p>Core has no bundle named {escapeControl(bundleId)}.</p>
          </Note>
        </div>
      );
    }

    const items: PanelItem[] = [
      {
        label: "Overview",
        content: (
          <BundleOverviewTab
            bundle={bundle}
            detail={detail}
            detailError={detailQuery.error}
            status={status}
            build={build}
            feeds={feedsQuery.data ?? []}
            formats={formatsQuery.data}
            bundles={bundles}
            profiles={profilesQuery.data ?? []}
            warnings={activeWarnings}
            onDismissWarnings={() => setBundleWarnings(bundle.id, [])}
            go={go}
          />
        ),
      },
      ...(bundle.suricata_rules || detail?.suricata_rules_file
        ? [
            {
              label: "Coverage" as const,
              content: (
                <BundleCoverageTab
                  bundleId={bundle.id}
                  detail={detail}
                  detailPending={detailQuery.isPending}
                  detailError={detailQuery.error}
                  onRetryDetail={() => void detailQuery.refetch()}
                  go={go}
                />
              ),
            },
          ]
        : []),
      {
        label: "History",
        content: <BundleVersionsPanel bundleId={bundle.id} purpose={bundle.purpose} status={detail ?? status} />,
      },
      {
        label: "Settings",
        content: (
          <BundleSettingsPanel
            key={bundle.id}
            bundle={bundle}
            feeds={feedsQuery.data ?? []}
            formats={formatsQuery.data}
            feedsError={feedsQuery.error}
            onRetryFeeds={() => void feedsQuery.refetch()}
            warnings={activeWarnings}
            onWarnings={(items) => setBundleWarnings(bundle.id, items)}
            go={go}
          />
        ),
      },
    ];

    return <Panels items={items} tab={tab} setTab={setTab} />;
  }

  return (
    <>
      <div className="panel-head">
        <strong>{escapeControl(bundle?.name || bundleId)}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">{renderContent()}</div>
    </>
  );
}
