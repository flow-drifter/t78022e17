import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Check, Gauge, Layers, Plus, RefreshCw, Search, X } from "lucide-react";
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
  ProfileDef,
} from "@/api/types";
import { PARTIAL_EXPLANATION, REWRITE_ORDER_UNKNOWN, validateBundleCheckInput } from "@/features/check/preview";
import { feedSource } from "@/features/feeds/state";
import { formatBytes, formatSeconds } from "@/lib/format";
import { generateEntityId } from "@/lib/ids";
import { BUILD_STATE, BUNDLE_PURPOSE, failedBuildEffect, label, matchRoleLabel, options, TIER } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  ActionHint,
  Choice,
  FactList,
  type FactRow,
  HeaderLink,
  Identity,
  InlineEdit,
  LinkRow,
  Note,
  PanelAction,
  type PanelItem,
  Panels,
  QuickActions,
  MultiChoice,
  Toggle,
  Section,
  SettingInput,
  SettingLabel,
  SettingsGroup,
  State,
} from "../../console/primitives";
import { IgnoreBundleField } from "../../console/ignore-setting";
import { bundlePurpose, fmt, type Go, type LinkProps, type LiveFilters, type SelectTab } from "../../console/routes";
import { useListPage } from "../../console/table";
import { relativeTime, timestamp } from "../../console/time";
import { nameIn } from "./entity-name";
import { CopyPanel, copyName, copyNameProblem, DuplicateSection, useCopySeed } from "./duplicate";
import { InspectorShell, useRenameEntity } from "./inspector-shell";
import { Loading, loadingFacts, loadingPanels } from "./loading";
import { ignoringBundles, picketOff, sameIgnore } from "@/features/bundles/picket";
import { BroadReviewNote, useBroadReview } from "./broad-review";
import {
  classifyBundleCheck,
  computeBundleStorage,
  findBundleConflictFields,
  formatBundleVersionLabel,
  formatDryRunSummary,
  formatStorageLine,
  formatVersionStats,
  memberTier,
  mergeBundleEdits,
  purposeHasEdgeVersions,
  sameBundleFeeds,
  type BundleTier,
} from "./bundle-helpers";
import { bundleAcceptsFeed, feedFormatLabel } from "./download-url";
import { Field } from "./field";
import { formatConflictMessage, isIntentChangedError } from "./intent-conflict";
import { ListFilters } from "./filter-menu";
import { ListPage, ListRow } from "./list-page";
import { availableFeedRuleTypes, effectiveMemberRuleTypes } from "./permanent-rule";
import { useCreateRoute } from "./create-route";
import { useLiveSession } from "./provider";
import { PageReadNote, ReadErrorNote } from "./read-note";
import { useQueryPages } from "./query-pages";
import { EntityConflictBanner, LiveDeleteSection } from "./references";
import { BundleAlerts, BundleSafetySummary, BundleSafetyTab } from "./bundle-safety";
import { LiveBundleTrialCard } from "./trials";
import { mapWriteError } from "./write-feedback";

const PURPOSE_OPTIONS: { value: BundlePurpose; label: string }[] = [
  { value: "block", label: BUNDLE_PURPOSE.block?.label ?? "Block" },
  { value: "allow", label: BUNDLE_PURPOSE.allow?.label ?? "Allow" },
  { value: "reference", label: BUNDLE_PURPOSE.reference?.label ?? "Reference" },
  { value: "lookup_scope", label: BUNDLE_PURPOSE.lookup_scope?.label ?? "Lookup scope" },
  { value: "ids", label: BUNDLE_PURPOSE.ids?.label ?? "IDS" },
  { value: "ignore", label: BUNDLE_PURPOSE.ignore?.label ?? "Ignore" },
];

type MemberRuleType = "dns" | "ip" | "browser";

const BUILD_POLL_MS = 3000;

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

  const report = useJobReports(ask?.id ?? null, (j) => j.kind === JOB_KIND.build && j.target === bundleId).at(-1);
  const detailQuery = useBundleDetail(bundleId, (query) => {
    if (live) return false;
    if (ask !== null && ask.answered !== null && !ask.ended && !bundleBuildOver(ask, query.state.data)) {
      return BUILD_POLL_MS;
    }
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
  } else if (purpose !== "ignore") {
    const active: string[] = effectiveMemberRuleTypes(feed, member, purpose, formats).map((rt) => RULE_TYPE_LABELS[rt]);
    if (feed.format === "suricata" && feed.modes?.suricata?.mode !== "drop") active.push("Suricata");
    parts.push(active.join(", ") || "No effective rules");
  }
  if ((purpose ?? "block") === "block" && member) {
    parts.push(label(TIER, memberTier(member)));
  }
  if (feed.enabled === false) {
    parts.push("Disabled");
  }
  return parts.join(" · ");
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

  async function handleCreate() {
    const trimmedName = name.trim();
    if (!trimmedName) throw new Error("Enter a bundle name.");
    try {
      await saveBundle.mutateAsync({
        body: {
          id: generatedId,
          name: trimmedName,
          purpose,
          feeds: [],
        },
      });
      notify(`Bundle ${trimmedName} created`);
      go("bundles", generatedId);
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <PanelAction
      route={useCreateRoute()}
      label="New bundle"
      icon={<Plus size={15} />}
      title="New bundle"
      submit="Create bundle"
      unsaved={name !== ""}
      submitDisabled={!name.trim()}
      onOpen={() => {
        setGeneratedId(generateEntityId());
        setName("");
        setPurpose("block");
      }}
      apply={handleCreate}
    >
      <Field label="Name">
        <input value={name} maxLength={128} onChange={(e) => setName(e.target.value)} placeholder="My block bundle" />
      </Field>
      <Field label="Purpose" help="What the bundle is for. Block and allow bundles decide names in profiles. Reference bundles warn when a list blocks what should work. Lookup scope bundles say which names a lookup provider is asked about. IDS bundles make a rules file for a firewall. Ignore bundles hold what block bundles leave out of the feeds of providers.">
        <Choice
          label="Purpose"
          value={purpose}
          options={PURPOSE_OPTIONS}
          onChange={(v) => setPurpose(v as BundlePurpose)}
        />
      </Field>
    </PanelAction>
  );
}

function asBundlePurposeFilter(value: string | undefined): "" | BundlePurpose {
  return PURPOSE_OPTIONS.find((o) => o.value === value)?.value ?? "";
}

export function LiveBundlesPage({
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
  const bundlesQuery = useEntities("bundles");
  const statusesQuery = useBundleStatuses();
  const purposeFilter = asBundlePurposeFilter(filters?.purpose);

  const bundles = bundlesQuery.data ?? [];
  const statuses = useMemo(
    () => new Map((statusesQuery.data ?? []).map((s) => [s.bundle, s])),
    [statusesQuery.data],
  );

  const visible = bundles.filter((b) => !purposeFilter || (b.purpose ?? "block") === purposeFilter);

  return (
    <ListPage
      label="Bundles"
      className="bundles"
      actions={<CreateBundlePanel go={go} />}
      tools={
        <ListFilters
          filters={filters}
          onChange={onRouteChange}
          items={[{ kind: "purpose", param: "purpose", value: purposeFilter, options: PURPOSE_OPTIONS }]}
        />
      }
      notes={
        <>
          <PageReadNote query={bundlesQuery} severity="critical" title="Could not load bundles" />
          {!bundlesQuery.error && (
            <PageReadNote
              query={statusesQuery}
              title={statusesQuery.data ? "Could not refresh bundle statuses — showing last loaded values" : "Could not load bundle statuses"}
            />
          )}
        </>
      }
      columns={[
        "Bundle",
        { name: "Purpose", className: "col-secondary" },
        { name: "Status", className: "col-status" },
        { name: "Compiled", className: "col-secondary" },
        { name: "Feeds", className: "col-secondary" },
      ]}
      query={bundlesQuery}
      loading="Loading bundles…"
      empty={visible.length === 0 && "No matching bundles."}
      count={`Showing ${fmt(visible.length)} of ${fmt(bundles.length)} ${bundles.length === 1 ? "bundle" : "bundles"}`}
    >
      {visible.map((b) => {
        const id = b.id ?? "";
        // An ignore bundle is never built.
        const st = b.purpose === "ignore" ? undefined : statuses.get(id);
        const badge = bundleBuildBadge(st);
        const unread = statusesQuery.isPending && b.purpose !== "ignore" ? <Loading layout="text">Loading bundle status…</Loading> : "—";
        return (
          <ListRow
            key={id}
            selected={selectedId === id}
            link={rowLink(id)}
            icon={Layers}
            name={
              <>
                <span title={escapeControl(b.name || id)}>{escapeControl(b.name || id)}</span>
                {b.trial_profile && <State tone="blue">Trial</State>}
              </>
            }
          >
            <td className="col-secondary">{BUNDLE_PURPOSE[b.purpose ?? "block"]?.label ?? escapeControl(b.purpose ?? "block")}</td>
            <td>
              {st ? <State tone={badge.tone}>{badge.label}</State> : unread}
            </td>
            <td className="col-secondary">
              {st ? fmt(compiledTotalSum(st.compiled_totals)) : unread}
            </td>
            <td className="col-secondary">{fmt(b.feeds?.length ?? 0)}</td>
          </ListRow>
        );
      })}
    </ListPage>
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
    <Section title="Check a name" icon={Search}>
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
                        {escapeControl(feedName)} ({escapeControl(matchRoleLabel(m.role))}):{" "}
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
    </Section>
  );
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

const COMPILED_LABELS = [
  "DNS keys",
  "Wildcard patterns",
  "Regex patterns",
  "Rich DNS rules",
  "IP runs",
  "Browser rules",
  "Original Suricata signatures",
];

/** `totals` is left out while they load. */
function CompiledTotalsSection({ totals }: Readonly<{ totals: CompiledTotals | undefined }>) {
  if (!totals) {
    return (
      <Section title="Compiled totals">
        <FactList rows={loadingFacts(COMPILED_LABELS)} />
      </Section>
    );
  }
  const values = [
    `${fmt(totals.dns_keys)} (${fmt(totals.hot_keys)} hot · ${fmt(totals.cold_keys)} cold)`,
    fmt(totals.wildcard_patterns),
    fmt(totals.regex_patterns),
    fmt(totals.rich_rules),
    fmt(totals.ip_runs),
    fmt(totals.browser_rules),
    fmt(totals.suricata_signatures),
  ];
  const rows: FactRow[] = COMPILED_LABELS.map((label, i) => ({ label, value: values[i] }));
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
  const { items: versions, pager } = useQueryPages(versionsQuery, "builds");
  const hasCurrent = status
    ? Boolean(status.head)
    : Boolean(versionsQuery.data?.pages.some((page) => page.items.some((v) => v.current)));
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
      {versionsQuery.isPending && versions.length === 0 && (
        <Section title="Published builds">
          <Loading>Loading build history…</Loading>
        </Section>
      )}
      {versionsQuery.error && versions.length === 0 && (
        <ReadErrorNote
          title="Could not load build history"
          error={versionsQuery.error}
          inCard
          onRetry={() => void versionsQuery.refetch()}
        />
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
            {pager}
          </div>
          {versionsQuery.error && (
            <ReadErrorNote
              title="Could not load more build history"
              error={versionsQuery.error}
              retrying={versionsQuery.isFetching}
              onRetry={() => {
                if (versionsQuery.isFetchNextPageError) void versionsQuery.fetchNextPage();
                else void versionsQuery.refetch();
              }}
            />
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
  /** Null follows Picket's default. */
  ignore?: NonNullable<BundleDef["ignore"]> | null;
  feeds?: BundleFeed[];
  rememberedMembers: Record<string, BundleFeed>;
}

interface BundleConflictState {
  current: BundleDef & { id: string };
  fields: string[];
  count: number;
}

type CompatibleFeed = FeedDef & { id: string };

function MemberFeedPicker({
  feeds,
  selected,
  purpose,
  formats,
  onToggle,
}: Readonly<{
  feeds: CompatibleFeed[];
  selected: CompatibleFeed[];
  purpose?: BundlePurpose;
  formats?: readonly FormatInfo[];
  onToggle: (id: string) => void;
}>) {
  const members = new Set(selected.map((feed) => feed.id));
  const sources = useEntities("feed-providers").data;
  return (
    <MultiChoice
      label="Compatible feeds"
      noun="feeds"
      prompt="Find or add feeds…"
      value={[...members]}
      options={feeds.map((feed) => ({
        value: feed.id,
        search: [feed.name, feed.id, feed.provider, feedSource(feed, sources), feedFormatLabel(feed.format)].join(" "),
        label: (
          <span className="feed-option">
            {escapeControl(feed.name || feed.id)}
            <small>{feedSource(feed, sources)} · {memberRuleTypesSummary(feed, undefined, purpose, formats)}</small>
          </span>
        ),
      }))}
      onChange={(ids) => {
        const picked = new Set(ids);
        for (const { id } of feeds) {
          if (members.has(id) !== picked.has(id)) onToggle(id);
        }
      }}
    />
  );
}

function BundleMemberRow({
  feed,
  member,
  purpose,
  formats,
  supportsMemoryCap,
  picket,
  onToggleMember,
  onToggleRuleType,
  onTierChange,
}: Readonly<{
  feed: CompatibleFeed;
  member: BundleFeed;
  purpose: BundlePurpose | undefined;
  formats?: readonly FormatInfo[];
  supportsMemoryCap: boolean;
  /** One of Picket's defaults: it is switched off, not removed. */
  picket: boolean;
  onToggleMember: () => void;
  onToggleRuleType: (rt: MemberRuleType) => void;
  onTierChange: (tier: BundleTier) => void;
}>) {
  const name = escapeControl(feed.name || feed.id);
  const sources = useEntities("feed-providers").data;
  const availableTypes = availableFeedRuleTypes(feed, purpose, formats);
  const effectiveTypes = effectiveMemberRuleTypes(feed, member, purpose, formats);
  const emptyEffective = purpose !== "ids" && purpose !== "ignore" && effectiveTypes.length === 0;
  const meta = purpose === "ids" ? memberRuleTypesSummary(feed, member, purpose, formats) : feedFormatLabel(feed.format);

  return (
    <div className="bundle-member">
      <div className="row">
        <div>
          <strong>{name}</strong>
          {feed.enabled === false && purpose !== "ids" && <> <State tone="gray">Disabled</State></>}
          <small>{picket ? "Picket default" : feedSource(feed, sources)} · {meta}</small>
        </div>
        {picket ? (
          <Toggle inline label={`${name} in this bundle`} value onChange={onToggleMember} />
        ) : (
          <button type="button" className="icon" aria-label={`Remove ${name} from bundle`} onClick={onToggleMember}>
            <X size={15} />
          </button>
        )}
      </div>
      {feed.enabled === false && (
        <small className="muted">The feed is off, but the entries it has stay in effect.</small>
      )}
      {availableTypes.length > 0 && (
        <div className="row member-rules">
          <small>Rule types</small>
          {availableTypes.map((rt) => {
            const checked = effectiveTypes.includes(rt);
            const last = checked && effectiveTypes.length === 1;
            return (
              <button
                key={rt}
                type="button"
                aria-label={`${name}: ${rt}`}
                aria-pressed={checked}
                aria-disabled={last}
                title={last ? "At least one rule type is required" : undefined}
                onClick={() => { if (!last) onToggleRuleType(rt); }}
              >
                {checked && <Check size={13} />}
                {RULE_TYPE_LABELS[rt]}
              </button>
            );
          })}
        </div>
      )}
      {emptyEffective && (
        <small role="alert">
          No effective rules from this feed will enter this bundle (check feed storage modes or selected rule types).
        </small>
      )}
      {supportsMemoryCap && (
        <div className="row">
          <small>Storage</small>
          <Choice
            small
            label={`${name}: storage tier`}
            value={memberTier(member)}
            options={options(TIER)}
            onChange={(val) => onTierChange(val as BundleTier)}
          />
        </div>
      )}
    </div>
  );
}

/** One of Picket's defaults that the bundle goes without. */
function SwitchedOffRow({ name, onSwitchOn }: Readonly<{ name: string; onSwitchOn: () => void }>) {
  return (
    <div className="bundle-member">
      <div className="row">
        <div>
          <strong>{name}</strong>
          <small>Picket default · Off</small>
        </div>
        <Toggle inline label={`${name} in this bundle`} value={false} onChange={onSwitchOn} />
      </div>
    </div>
  );
}

/** The ignore setting as the form shows it. */
function draftIgnore(draft: BundleSettingsDraft | null, base: BundleDef) {
  return draft?.ignore === undefined ? base.ignore : draft.ignore;
}

/** What the button that saves says, where it isn't the usual. */
function submitLabel(isCopy: boolean, needsReview: boolean): string | undefined {
  if (isCopy) return "Create bundle";
  return needsReview ? "Save anyway" : undefined;
}

/** What a bundle sets. All else is its own state, such as its revision or the trial it came from. */
function bundleSettings({ description, purpose, feeds, hot_max_mib, ignore, max_shard_keys, pattern_budget_mib }: BundleDef): BundleDef {
  return { description, purpose, feeds, hot_max_mib, ignore, max_shard_keys, pattern_budget_mib };
}

function BundleSettingsPanel({
  bundle,
  bundles,
  feeds,
  formats,
  feedsError,
  feedsPending,
  onRetryFeeds,
  copy,
  duplicateProblem,
  onDuplicate,
  go,
}: Readonly<{
  bundle: BundleDef & { id: string };
  bundles: readonly BundleDef[];
  feeds: readonly FeedDef[];
  formats?: readonly FormatInfo[];
  feedsError: unknown;
  feedsPending: boolean;
  onRetryFeeds: () => void;
  /** The bundle is a copy that isn't saved yet. */
  copy?: { cancel: () => void };
  duplicateProblem?: string;
  onDuplicate?: () => void;
  go: Go;
}>) {
  const qc = useQueryClient();
  const { notify } = useLiveSession();
  const saveBundle = useSaveEntity("bundles");
  const deleteBundle = useDeleteEntity("bundles");
  const refsQuery = useReferences("bundle", bundle.id, !copy);

  const [draft, setDraft] = useState<BundleSettingsDraft | null>(null);
  const [conflict, setConflict] = useState<BundleConflictState | null>(null);
  const [saveError, setSaveError] = useState("");
  const broad = useBroadReview();
  const base = draft?.base ?? bundle;
  const savedFeeds = base.feeds ?? [];

  const name = draft?.name ?? base.name ?? "";
  const patternBudget = draft?.patternBudget ?? String(base.pattern_budget_mib ?? "");
  const hotMaxMib = draft?.hotMaxMib ?? (base.hot_max_mib == null ? "" : String(base.hot_max_mib));
  const ignore = draftIgnore(draft, base);
  const currentFeeds = draft?.feeds ?? savedFeeds;

  const externallyChanged = Boolean(
    draft && !conflict && bundle.revision && draft.base.revision && bundle.revision !== draft.base.revision,
  );
  const dirty =
    draft !== null &&
    (name.trim() !== (base.name ?? "").trim() ||
      patternBudget !== String(base.pattern_budget_mib ?? "") ||
      hotMaxMib !== (base.hot_max_mib == null ? "" : String(base.hot_max_mib)) ||
      !sameIgnore(ignore, base.ignore) ||
      !sameBundleFeeds(currentFeeds, savedFeeds));

  const compatibleFeeds = feeds.filter(
    (f): f is CompatibleFeed => Boolean(f.id && bundleAcceptsFeed(bundle.purpose, f)),
  );
  const members = new Map(currentFeeds.map((member) => [member.feed, member]));
  const selected = compatibleFeeds.flatMap((feed) => {
    const member = members.get(feed.id);
    return member ? [{ feed, member }] : [];
  });
  const supportsMemoryCap = (bundle.purpose ?? "block") === "block";
  const picket = new Set([...(base.picket ?? []), ...(base.picket_off ?? [])]);
  const switchedOff = compatibleFeeds.filter((f) => picketOff(base, currentFeeds).includes(f.id));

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
      ...(ignore === undefined ? {} : { ignore }),
      feeds: currentFeeds,
      picket_off: picketOff(base, currentFeeds),
    };
  }

  /** What a save sends (over a conflicting change: `over`), and core's review of exactly that. */
  function composeSave(over: BundleConflictState | null) {
    const mine = buildDraftBody();
    const saveBase = over ? over.current : base;
    const body = over ? mergeBundleEdits(base, mine, over.current, supportsMemoryCap) : mine;
    const reviewed = [saveBase.revision, JSON.stringify(body)];
    return { saveBase, body, reviewed, review: broad.reviewOf(reviewed) };
  }

  async function createCopy() {
    const body = { ...bundleSettings(buildDraftBody()), id: bundle.id, name: name.trim() };
    const nameProblem = copyNameProblem("bundle", name, bundles);
    if (nameProblem) throw new Error(nameProblem);
    try {
      await saveBundle.mutateAsync({ body });
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
    notify("Bundle duplicated");
    go("bundles", bundle.id);
  }

  async function saveWithBase(reviewedConflict: BundleConflictState | null) {
    setSaveError("");
    validateDraft();
    if (copy) return createCopy();
    const { saveBase: effectiveBase, body, reviewed, review } = composeSave(reviewedConflict);
    try {
      await saveBundle.mutateAsync({
        id: bundle.id,
        body,
        base: effectiveBase,
        flags: review ? undefined : { review_broad: true },
      });
      resetDraft();
      notify("Bundle saved");
    } catch (e) {
      broad.take(e, reviewed);
      if (e instanceof StaleEntity || isIntentChangedError(e)) {
        const latestRaw =
          e instanceof StaleEntity && e.current && typeof e.current === "object"
            ? (e.current as BundleDef)
            : await getEntity("bundles", bundle.id).catch(() => bundle);
        const latest: BundleDef & { id: string } = { ...latestRaw, id: bundle.id };
        const fields = findBundleConflictFields(effectiveBase, body, latest, supportsMemoryCap);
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
      go.list();
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  const effectiveConflict =
    conflict ??
    (externallyChanged
      ? {
          current: bundle,
          fields: findBundleConflictFields(base, buildDraftBody(), bundle, supportsMemoryCap),
          count: 1,
        }
      : null);

  const review = dirty ? composeSave(effectiveConflict).review : null;

  let memberFeedsContent: ReactNode;
  if (feedsError != null) {
    memberFeedsContent = (
      <ReadErrorNote
        title="Could not load feeds"
        error={feedsError}
        detail="Retry loading feeds before changing bundle membership."
        inCard
        onRetry={onRetryFeeds}
      />
    );
  } else if (feedsPending) {
    memberFeedsContent = <Loading layout="fields" data-settings-loading="true">Loading member feeds…</Loading>;
  } else if (compatibleFeeds.length === 0) {
    memberFeedsContent = <p className="muted">No compatible feeds available.</p>;
  } else {
    memberFeedsContent = (
      <>
        <MemberFeedPicker
          feeds={compatibleFeeds}
          selected={selected.map(({ feed }) => feed)}
          purpose={bundle.purpose}
          formats={formats}
          onToggle={toggleMember}
        />
        {selected.map(({ feed, member }) => (
          <BundleMemberRow
            key={feed.id}
            feed={feed}
            member={member}
            purpose={bundle.purpose}
            formats={formats}
            supportsMemoryCap={supportsMemoryCap}
            picket={picket.has(feed.id)}
            onToggleMember={() => toggleMember(feed.id)}
            onToggleRuleType={(rt) => toggleMemberRuleType(feed, rt)}
            onTierChange={(tier) => setMemberTier(feed.id, tier)}
          />
        ))}
        {switchedOff.map((feed) => (
          <SwitchedOffRow key={feed.id} name={escapeControl(feed.name || feed.id)} onSwitchOn={() => toggleMember(feed.id)} />
        ))}
      </>
    );
  }

  return (
    <>
      <InlineEdit
        dirty={dirty || copy !== undefined}
        unsaved={dirty}
        submit={submitLabel(copy !== undefined, review !== null)}
        submitDisabled={Boolean(effectiveConflict)}
        error={saveError}
        cancel={copy ? copy.cancel : resetDraft}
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
        <Section title="Bundle settings">
          <Field label="Name">
            <SettingInput
              aria-label="Name"
              value={name}
              maxLength={128}
              onChange={(e) => patchDraft((d) => ({ ...d, name: e.target.value }))}
            />
          </Field>
          {supportsMemoryCap && (
            <label className="field">
              <SettingLabel label="Memory cap (MiB)" help="How much memory a gateway may use for this bundle. Names beyond it are read from disk, which is slower. Leave it empty for no cap." />
              <SettingInput
                aria-label="Memory cap (MiB)"
                type="number"
                min={1}
                max={65536}
                step={1}
                value={hotMaxMib}
                placeholder="No cap"
                onChange={(e) => patchDraft((d) => ({ ...d, hotMaxMib: e.target.value }))}
              />
              <small>
                For feeds whose storage is <strong>{label(TIER, "auto")}</strong>: the names used most stay in memory. When they don’t all fit, they fill 95%
                of the cap, which leaves room for new names.
              </small>
            </label>
          )}
          {supportsMemoryCap && (
            <IgnoreBundleField
              value={ignore}
              bundles={bundles}
              edited={!copy && !sameIgnore(ignore, base.ignore)}
              onChange={(next) => patchDraft((d) => ({ ...d, ignore: next }))}
            />
          )}
          {bundle.purpose !== "ids" && bundle.purpose !== "ignore" && (
            <SettingsGroup title="Pattern budget" icon={Gauge}>
              <div className="field">
                <SettingInput
                  aria-label="Pattern budget (MiB)"
                  type="number"
                  min={1}
                  max={1024}
                  step={1}
                  value={patternBudget}
                  onChange={(e) => patchDraft((d) => ({ ...d, patternBudget: e.target.value }))}
                />
                <small>Rebuilds this bundle from stored rules. Gateway memory limits stay unchanged.</small>
              </div>
            </SettingsGroup>
          )}
        </Section>
        <Section
          title="Member feeds"
          action={feedsError == null && compatibleFeeds.length > 0 && (
            <small aria-live="polite">{fmt(selected.length)} of {fmt(compatibleFeeds.length)} selected</small>
          )}
        >
          {memberFeedsContent}
        </Section>
      </InlineEdit>

      {onDuplicate && <DuplicateSection noun="bundle" dirty={dirty} problem={duplicateProblem} onDuplicate={onDuplicate} />}

      {!copy && (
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
      )}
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
  detailPending: boolean,
): FactRow[] {
  const rows: FactRow[] = [
    { label: "ID", value: escapeControl(bundle.id) },
    ...(detailPending && !effectiveStatus
      ? loadingFacts(["Version", "Last built"])
      : [
          { label: "Version", value: formatBundleVersionLabel(bundle.purpose, effectiveStatus?.head) },
          { label: "Last built", value: effectiveStatus?.built_at ? relativeTime(effectiveStatus.built_at) : "—" },
        ]),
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
  if (detailPending && !storage) {
    rows.push(...loadingFacts(["Memory per gateway", ...(isBlock ? ["Storage breakdown"] : [])]));
  }
  if (bundle.revision) {
    rows.push({ label: "Revision", value: escapeControl(bundle.revision.slice(0, 16)) });
  }
  return rows;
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
      await save.mutateAsync({
        id: bundle.id, base: bundle, body: { ...bundle, pattern_budget_mib: budget },
      });
      notify("Pattern budget saved");
    } catch (error) {
      notify(mapWriteError(error).message);
    }
  }
  return (
    <Note severity={notice.dropped ? "critical" : "warning"} title={title}
      action={alertId != null && <HeaderLink link={go.link("alerts", String(alertId))} label="View alert" />}>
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

function MemberFeedsSection({
  bundle,
  feeds,
  formats,
  go,
}: Readonly<{ bundle: BundleDef; feeds: readonly FeedDef[]; formats?: readonly FormatInfo[]; go: Go }>) {
  const members = (bundle.feeds ?? []).filter((m): m is typeof m & { feed: string } => Boolean(m.feed));
  const { items, pager } = useListPage(members, "feeds");
  return (
    <Section title="Member feeds">
      {members.length === 0 && <p className="muted">No feeds assigned.</p>}
      {items.map((member) => {
        const feed = feeds.find((f) => f.id === member.feed);
        return (
          <LinkRow
            key={member.feed}
            go={go}
            page="feeds"
            id={member.feed}
            label={escapeControl(feed?.name || member.feed)}
            meta={memberRuleTypesSummary(feed, member, bundle.purpose, formats)}
          />
        );
      })}
      {pager}
    </Section>
  );
}

/** An ignore bundle is never built, so it has no status, versions or checks. */
function IgnoreBundleOverview({
  bundle,
  bundles,
  feeds,
  go,
}: Readonly<{ bundle: BundleDef & { id: string }; bundles: readonly BundleDef[]; feeds: readonly FeedDef[]; go: Go }>) {
  const users = ignoringBundles(bundle.id, bundles).filter((b): b is BundleDef & { id: string } => Boolean(b.id));
  const { items, pager } = useListPage(users, "bundles");
  return (
    <>
      <Identity icon={<Layers size={22} />} title={escapeControl(bundle.name || bundle.id)}>
        {bundlePurpose(bundle.purpose)} bundle
      </Identity>
      <Section title="Bundle details">
        <FactList rows={[{ label: "ID", value: escapeControl(bundle.id) }]} />
      </Section>
      <MemberFeedsSection bundle={bundle} feeds={feeds} go={go} />
      <Section title="Block bundles that use it">
        {users.length === 0 && <p className="muted">No block bundle uses it.</p>}
        {items.map((b) => (
          <LinkRow key={b.id} go={go} page="bundles" id={b.id} label={escapeControl(b.name || b.id)} meta="Block bundle" />
        ))}
        {pager}
      </Section>
      <BundleAlerts bundleId={bundle.id} go={go} />
    </>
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
  const trialingProfiles = profiles.filter((p): p is ProfileDef & { id: string } =>
    Boolean(p.id && (p.trial_bundles ?? []).includes(bundle.id)),
  );
  const refSummary = isReference ? (refFindingsQuery.data ?? []).find((r) => r.bundle === bundle.id) : undefined;
  const checkedPage = useListPage(refSummary?.checked_feeds ?? [], "feeds");
  const showLastBuildError = Boolean(effectiveStatus?.error) && build.progress?.state !== "failed";
  const showSuricataLink = bundle.purpose === "ids" || Boolean(effectiveStatus?.rules_file);
  const detailPending = build.detailQuery.isPending;
  const statusPending = detailPending && !effectiveStatus;
  const detailRows = buildBundleDetailRows(bundle, effectiveStatus, storage, isBlock, detailPending);

  return (
    <>
      <Identity icon={<Layers size={22} />} title={escapeControl(bundle.name || bundle.id)}>
        {statusPending && !build.progress ? (
          <Loading layout="text">Loading bundle status…</Loading>
        ) : (
          <State tone={badge.tone}>{badge.label}</State>
        )}
        <span> · {bundlePurpose(bundle.purpose)} bundle</span>
        {effectiveStatus?.built_at && <span> · {relativeTime(effectiveStatus.built_at)}</span>}
      </Identity>

      {effectiveStatus?.pattern_notice && (
        <PatternNotice bundle={bundle} notice={effectiveStatus.pattern_notice} alertId={detail?.pattern_alert_id}
          building={effectiveStatus.building} go={go} />
      )}

      {detailError != null && (
        <ReadErrorNote
          title={detail ? "Could not refresh live bundle status" : "Could not load live bundle status"}
          error={detailError}
          onRetry={() => void build.detailQuery.refetch()}
        />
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
          <p>Newer entries waiting from: {behindFeeds.map((id) => escapeControl(nameIn(feeds, id))).join(", ")}.</p>
        </Note>
      )}

      {earlierParserFeeds.length > 0 && (
        <Note title="Some feeds are as an earlier Picket version read them">
          <p>
            {earlierParserFeeds.map((id, i) => (
              <span key={id}>
                {i > 0 && ", "}
                <a className="text-link" {...go.link("feeds", id)}>
                  {escapeControl(nameIn(feeds, id))}
                </a>
              </span>
            ))}
            . Each feed&apos;s page says what it waits for.
          </p>
        </Note>
      )}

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

      {/* Keep "Bundle details" and "Version" fact row intact for live-core E2E verification. */}
      <Section title="Bundle details">
        <FactList rows={detailRows} />
        {showSuricataLink && (
          <HeaderLink link={go.link("ids", bundle.id)} label="IDS integration" />
        )}
      </Section>

      {(effectiveStatus || statusPending) && <CompiledTotalsSection totals={effectiveStatus?.compiled_totals} />}

      {trialingProfiles.map((profile) => (
        <LiveBundleTrialCard
          key={`${bundle.id}:${profile.id}`}
          profile={profile}
          bundle={bundle}
          bundles={bundles}
          profiles={profiles}
          go={go}
          onDone={(outcome) => {
            if (outcome.deleted) go.list();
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

      <MemberFeedsSection bundle={bundle} feeds={feeds} formats={formats} go={go} />

      {refSummary && (
        <Section title="Feeds checked against this reference">
          <FactList
            rows={[
              { label: "Checked feeds", value: fmt(refSummary.checked_feeds.length) },
              { label: "Unassigned feeds", value: fmt(refSummary.unassigned_feeds?.length ?? 0) },
              { label: "Open findings", value: fmt(refSummary.open_findings) },
            ]}
          />
          {checkedPage.items.map((fid) => {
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
          {checkedPage.pager}
        </Section>
      )}

      <BundleSafetySummary bundleId={bundle.id} detail={detail} go={go} />
      <BundleAlerts bundleId={bundle.id} go={go} />
    </>
  );
}

export function LiveBundleInspector({
  bundleId,
  tab: routeTab,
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
  // Until a copy can start, its settings say what is missing.
  const tab = routeTab === "Duplicate" ? "Settings" : routeTab;
  const saveName = useRenameEntity("bundles", bundleId);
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
  const duplicateProblem = bundlesQuery.error ? errorMessage(bundlesQuery.error) : undefined;
  const copy = useCopySeed(
    routeTab === "Duplicate",
    bundle && !bundlesQuery.isFetching && !duplicateProblem
      ? () => ({ ...bundleSettings(bundle), id: generateEntityId(), name: copyName(bundle, bundles) })
      : undefined,
  );
  if (copy) {
    return (
      <CopyPanel title="Duplicate bundle" onClose={() => setTab("Settings")}>
        {(close) => (
          <BundleSettingsPanel
            bundle={copy}
            feeds={feedsQuery.data ?? []}
            formats={formatsQuery.data}
            feedsError={feedsQuery.error}
            feedsPending={feedsQuery.isPending}
            onRetryFeeds={() => void feedsQuery.refetch()}
            bundles={bundles}
            copy={{ cancel: close }}
            go={go}
          />
        )}
      </CopyPanel>
    );
  }

  function renderContent() {
    if (bundlesQuery.isPending) return <Panels tab={tab} setTab={setTab} items={loadingPanels(["Overview", "Safety", "History", "Settings"], tab, "Loading bundle…")} />;
    if (bundlesQuery.isError && !bundle) {
      return (
        <div className="tab-body">
          <ReadErrorNote
            severity="critical"
            title="Could not load bundle"
            error={bundlesQuery.error}
            inCard
            onRetry={() => void bundlesQuery.refetch()}
          />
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

    const ignores = bundle.purpose === "ignore";
    const items: PanelItem[] = [
      {
        label: "Overview",
        content: ignores ? (
          <IgnoreBundleOverview bundle={bundle} bundles={bundles} feeds={feedsQuery.data ?? []} go={go} />
        ) : (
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
            go={go}
          />
        ),
      },
      ...(bundle.purpose === "ids" || ignores
        ? []
        : [{ label: "Safety" as const, content: <BundleSafetyTab bundleId={bundle.id} detail={detail} error={detailQuery.error} onRetry={() => void detailQuery.refetch()} go={go} /> }]),
      ...(ignores
        ? []
        : [{ label: "History" as const, content: <BundleVersionsPanel bundleId={bundle.id} purpose={bundle.purpose} status={detail ?? status} /> }]),
      {
        label: "Settings",
        content: (
          <BundleSettingsPanel
            key={bundle.id}
            bundle={bundle}
            bundles={bundles}
            feeds={feedsQuery.data ?? []}
            formats={formatsQuery.data}
            feedsError={feedsQuery.error}
            feedsPending={feedsQuery.isPending}
            onRetryFeeds={() => void feedsQuery.refetch()}
            duplicateProblem={duplicateProblem}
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
      title={escapeControl(bundle?.name || bundleId)}
      rename={bundle ? { id: bundleId, name: bundle.name || bundleId, save: saveName } : undefined}
      dismiss={dismiss}
    >
      {renderContent()}
    </InspectorShell>
  );
}
