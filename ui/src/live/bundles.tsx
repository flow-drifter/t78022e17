import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight, Layers, Plus, RefreshCw, Search, Trash2, X } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { JOB_KIND, useConnection, useJobReports, type JobReport } from "@/api/events";
import { client, unwrap } from "@/api/http";
import { readOrder } from "@/api/order";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import {
  useBuildBundleNow,
  useBundleDetail,
  useBundleStatuses,
  useBundleVersions,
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
  ProfileDef,
} from "@/api/types";
import { validateBundleCheckInput } from "@/features/check/preview";
import { formatSeconds } from "@/lib/format";
import { generateEntityId } from "@/lib/ids";
import { BUNDLE_PURPOSE, BUILD_STATE, failedBuildEffect } from "@/lib/terms";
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
  SettingsGroup,
  State,
  Toggle,
  type FactRow,
  type PanelItem,
} from "../../console/primitives";
import { bundlePurpose, fmt, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { bundleAcceptsFormat, feedFormatLabel } from "./download-url";
import { LiveSuricataCoverage } from "./ids";
import { effectiveMemberRuleTypes } from "./permanent-rule";
import { useLiveSession } from "./provider";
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

const MEMBER_RULE_TYPES: readonly MemberRuleType[] = ["dns", "ip", "browser"];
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
  const detailQuery = useBundleDetail(bundleId, (query) =>
    ask !== null && ask.answered !== null && !ask.ended && !live && !bundleBuildOver(ask, query.state.data)
      ? BUILD_POLL_MS
      : false,
  );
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
  status: Pick<BundleStatus, "status" | "building" | "behind_feeds"> | undefined,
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

function memberRuleTypesSummary(feed: FeedDef | undefined, member?: Pick<BundleFeed, "rule_types">): string {
  if (!feed) return "—";
  const active: string[] = effectiveMemberRuleTypes(feed, member).map((rt) => RULE_TYPE_LABELS[rt]);
  if (feed.format === "suricata" && feed.modes?.suricata?.mode !== "drop") active.push("Suricata");
  return `${feedFormatLabel(feed.format)} · ${active.join(", ") || "None"}`;
}

function CreateBundlePanel({ go }: Readonly<{ go: Go }>) {
  const { notify } = useLiveSession();
  const saveBundle = useSaveEntity("bundles");
  const [generatedId, setGeneratedId] = useState(generateEntityId);
  const [name, setName] = useState("");
  const [purpose, setPurpose] = useState<BundlePurpose>("block");
  const [description, setDescription] = useState("");
  const [suricataRules, setSuricataRules] = useState(false);

  const supportsSuricata = purpose === "block" || purpose === "allow";

  async function handleCreate() {
    const trimmedName = name.trim();
    if (!trimmedName) throw new Error("Enter a bundle name.");
    try {
      await saveBundle.mutateAsync({
        body: {
          id: generatedId,
          name: trimmedName,
          purpose,
          ...(description.trim() ? { description: description.trim() } : {}),
          ...(supportsSuricata ? { suricata_rules: suricataRules } : {}),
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
      label="New bundle"
      icon={<Plus size={15} />}
      title="New bundle"
      submit="Create bundle"
      submitDisabled={!name.trim()}
      onOpen={() => {
        setGeneratedId(generateEntityId());
        setName("");
        setPurpose("block");
        setDescription("");
        setSuricataRules(false);
      }}
      apply={handleCreate}
    >
      <label className="field">
        <span>Name</span>
        <input value={name} maxLength={100} onChange={(e) => setName(e.target.value)} placeholder="My block bundle" />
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
      <label className="field">
        <span>Description</span>
        <input
          value={description}
          maxLength={500}
          onChange={(e) => setDescription(e.target.value)}
          placeholder="Optional description"
        />
      </label>
      {supportsSuricata && (
        <Toggle label="Generate Suricata rules archive" value={suricataRules} onChange={setSuricataRules} />
      )}
    </PanelAction>
  );
}

export function LiveBundlesPage({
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
  const bundlesQuery = useEntities("bundles");
  const statusesQuery = useBundleStatuses();
  const [purposeFilter, setPurposeFilter] = useState("");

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

function outcomeDisplay(outcome: unknown): { label: string; tone: string } {
  if (typeof outcome === "string") {
    switch (outcome) {
      case "block":
        return { label: "Blocked", tone: "red" };
      case "allow":
        return { label: "Allowed", tone: "green" };
      case "exception":
        return { label: "Exception (passed over)", tone: "blue" };
      case "rewrite":
        return { label: "Rewritten", tone: "amber" };
      case "in_scope":
        return { label: "In scope", tone: "green" };
      default:
        return { label: "No match", tone: "gray" };
    }
  }
  if (outcome && typeof outcome === "object") {
    if ("rewrite" in outcome) return { label: "Rewritten", tone: "amber" };
    if ("host_mapping" in outcome) return { label: "Host mapping", tone: "amber" };
  }
  return { label: "No match", tone: "gray" };
}

function BundleCheckName({
  bundleId,
  head,
  feeds,
}: Readonly<{
  bundleId: string;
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
  const badge = result ? outcomeDisplay(result.outcome) : null;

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
            <State tone={badge.tone}>{badge.label}</State>{" "}
            {explainMatchSummary(decisive, matchedFeed, result.matches.length, checked?.name ?? "")}
            {builtNotice && <p>{builtNotice}</p>}
          </>
        )}
      </output>
    </SettingsGroup>
  );
}

function explainMatchSummary(
  decisive: { feed: string; rule: string } | undefined,
  matchedFeed: FeedDef | undefined,
  matchCount: number,
  checkedName: string,
): string {
  if (decisive) {
    return `Decisive rule from ${escapeControl(matchedFeed?.name || decisive.feed)} (${escapeControl(decisive.rule)}).`;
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

function BundleVersionsPanel({ bundleId }: Readonly<{ bundleId: string }>) {
  const versionsQuery = useBundleVersions(bundleId);
  if (versionsQuery.isPending) return <p>Loading build history…</p>;
  if (versionsQuery.error) {
    return (
      <Note severity="warning" title="Could not load build history">
        <p>{errorMessage(versionsQuery.error)}</p>
      </Note>
    );
  }
  const versions = versionsQuery.data.items;
  if (versions.length === 0) return <p className="muted">No published builds recorded yet.</p>;
  return (
    <Section title="Published builds">
      <div className="check-history">
        <ol>
          {versions.map((v) => (
            <li key={v.head} className="row">
              <code>
                {escapeControl(v.head.slice(0, 16))}
                {v.current ? " (current)" : ""}
              </code>
              <span>{v.published_at ? timestamp(v.published_at) : "—"}</span>
            </li>
          ))}
        </ol>
      </div>
    </Section>
  );
}

interface BundleSettingsDraft {
  base: BundleDef & { id: string };
  name?: string;
  description?: string;
  hotMaxMib?: string;
  suricataRules?: boolean;
  feeds?: BundleFeed[];
}

function sameBundleFeeds(a: readonly BundleFeed[], b: readonly BundleFeed[]): boolean {
  if (a.length !== b.length) return false;
  return a.every((m, idx) => {
    const o = b[idx];
    if (!o || m.feed !== o.feed) return false;
    const ra = m.rule_types ? [...m.rule_types].toSorted((x, y) => x.localeCompare(y)).join(",") : "";
    const rb = o.rule_types ? [...o.rule_types].toSorted((x, y) => x.localeCompare(y)).join(",") : "";
    return ra === rb;
  });
}

function BundleSettingsPanel({
  bundle,
  feeds,
  go,
}: Readonly<{
  bundle: BundleDef & { id: string };
  feeds: readonly FeedDef[];
  go: Go;
}>) {
  const { notify } = useLiveSession();
  const saveBundle = useSaveEntity("bundles");
  const deleteBundle = useDeleteEntity("bundles");

  const [draft, setDraft] = useState<BundleSettingsDraft | null>(null);
  const base = draft?.base ?? bundle;
  const savedFeeds = base.feeds ?? [];

  const name = draft?.name ?? base.name ?? "";
  const description = draft?.description ?? base.description ?? "";
  const hotMaxMib = draft?.hotMaxMib ?? (base.hot_max_mib == null ? "" : String(base.hot_max_mib));
  const suricataRules = draft?.suricataRules ?? Boolean(base.suricata_rules);
  const currentFeeds = draft?.feeds ?? savedFeeds;

  const externallyChanged = Boolean(draft && bundle.revision && draft.base.revision && bundle.revision !== draft.base.revision);
  const dirty =
    draft !== null &&
    (name.trim() !== (base.name ?? "").trim() ||
      description.trim() !== (base.description ?? "").trim() ||
      hotMaxMib !== (base.hot_max_mib == null ? "" : String(base.hot_max_mib)) ||
      suricataRules !== Boolean(base.suricata_rules) ||
      !sameBundleFeeds(currentFeeds, savedFeeds));

  const compatibleFeeds = feeds.filter((f) => f.id && bundleAcceptsFormat(bundle.purpose, f.format ?? "adblock"));
  const supportsSuricata = (bundle.purpose ?? "block") === "block" || bundle.purpose === "allow";
  const supportsMemoryCap = (bundle.purpose ?? "block") === "block";

  function patchDraft(update: (prev: BundleSettingsDraft) => BundleSettingsDraft) {
    setDraft((prev) => update(prev ?? { base: bundle }));
  }

  function toggleMember(feedId: string) {
    patchDraft((prev) => {
      const cur = prev.feeds ?? prev.base.feeds ?? [];
      const exists = cur.some((m) => m.feed === feedId);
      const next = exists ? cur.filter((m) => m.feed !== feedId) : [...cur, { feed: feedId }];
      return { ...prev, feeds: next };
    });
  }

  function toggleMemberRuleType(feedId: string, rt: MemberRuleType) {
    patchDraft((prev) => {
      const cur = prev.feeds ?? prev.base.feeds ?? [];
      const next = cur.map((m) => {
        if (m.feed !== feedId) return m;
        const active = new Set<MemberRuleType>(
          m.rule_types && m.rule_types.length > 0 ? (m.rule_types as MemberRuleType[]) : MEMBER_RULE_TYPES,
        );
        if (active.has(rt)) active.delete(rt);
        else active.add(rt);
        const list = MEMBER_RULE_TYPES.filter((x) => active.has(x));
        if (list.length === 0) return m;
        if (list.length === MEMBER_RULE_TYPES.length) {
          const nextMember: BundleFeed = { ...m };
          delete nextMember.rule_types;
          return nextMember;
        }
        return { ...m, rule_types: list };
      });
      return { ...prev, feeds: next };
    });
  }

  async function handleSave() {
    const trimmedCap = hotMaxMib.trim();
    const parsedCap = trimmedCap === "" ? null : Number(trimmedCap);
    if (parsedCap !== null && (!Number.isInteger(parsedCap) || parsedCap < 1 || parsedCap > 65536)) {
      throw new Error("Memory cap must be a whole number between 1 and 65536 MiB.");
    }
    const next: BundleDef = {
      ...base,
      name: name.trim(),
      description: description.trim(),
      ...(supportsMemoryCap ? { hot_max_mib: parsedCap } : {}),
      ...(supportsSuricata ? { suricata_rules: suricataRules } : {}),
      feeds: currentFeeds,
    };
    try {
      await saveBundle.mutateAsync({ id: bundle.id, body: next, base });
      setDraft(null);
      notify("Bundle saved");
    } catch (e) {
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

  return (
    <>
      {externallyChanged && (
        <Note
          severity="warning"
          title="Bundle changed elsewhere"
          action={
            <button type="button" className="text-link" onClick={() => setDraft(null)}>
              Reload latest
            </button>
          }
        >
          <p>Another edit updated this bundle while you were editing. Saving now will check the revision and refuse overwriting it.</p>
        </Note>
      )}
      <InlineEdit dirty={dirty} cancel={() => setDraft(null)} apply={handleSave}>
        <label className="field">
          <span>Name</span>
          <input value={name} maxLength={100} onChange={(e) => patchDraft((d) => ({ ...d, name: e.target.value }))} />
        </label>
        <label className="field">
          <span>Description</span>
          <input
            value={description}
            maxLength={500}
            onChange={(e) => patchDraft((d) => ({ ...d, description: e.target.value }))}
          />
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
          </label>
        )}
        {supportsSuricata && (
          <Toggle
            label="Generate Suricata rules archive"
            value={suricataRules}
            onChange={(v) => patchDraft((d) => ({ ...d, suricataRules: v }))}
          />
        )}
        <Section title="Member feeds">
          {compatibleFeeds.length === 0 ? (
            <p className="muted">No compatible feeds available.</p>
          ) : (
            compatibleFeeds.map((f) => {
              const fid = f.id ?? "";
              const member = currentFeeds.find((m) => m.feed === fid);
              const selectedTypes = member?.rule_types ?? MEMBER_RULE_TYPES;
              return (
                <div key={fid} className="inherited-field">
                  <label className="row">
                    <input type="checkbox" checked={Boolean(member)} onChange={() => toggleMember(fid)} />
                    <span>
                      {escapeControl(f.name || fid)}{" "}
                      <small className="muted">({memberRuleTypesSummary(f, member)})</small>
                    </span>
                  </label>
                  {member && bundle.purpose !== "ids" && (
                    <div className="chips">
                      {MEMBER_RULE_TYPES.map((rt) => (
                        <label key={rt} className="row">
                          <input
                            type="checkbox"
                            checked={selectedTypes.includes(rt)}
                            onChange={() => toggleMemberRuleType(fid, rt)}
                            aria-label={`${f.name || fid}: ${rt}`}
                          />
                          <span>{RULE_TYPE_LABELS[rt]}</span>
                        </label>
                      ))}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </Section>
      </InlineEdit>

      {!bundle.system && (
        <QuickActions>
          <Action
            label="Delete bundle"
            title="Delete this bundle?"
            submit="Delete bundle"
            danger
            deletesRecord
            icon={<Trash2 size={15} />}
            apply={handleDelete}
          >
            <p>
              Delete {escapeControl(bundle.name || bundle.id)}. Reference bundles selected in global safety settings
              cannot be deleted until removed from Safety settings.
            </p>
          </Action>
        </QuickActions>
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

function BundleOverviewTab({
  bundle,
  detail,
  detailError,
  status,
  build,
  feeds,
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
  bundles: readonly BundleDef[];
  profiles: readonly ProfileDef[];
  go: Go;
}>) {
  const isReference = bundle.purpose === "reference";
  const refFindingsQuery = useSafetyFindingsByReference(isReference);

  const effectiveStatus = detail ?? status;
  const badge = bundleBuildBadge(effectiveStatus, build.progress);
  const headVersion = effectiveStatus?.head ? escapeControl(effectiveStatus.head.slice(0, 16)) : "—";
  const behindFeeds = effectiveStatus?.behind_feeds ?? [];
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

  const showSuricataLink =
    bundle.suricata_rules ||
    Boolean(detail?.suricata_rules_file) ||
    Boolean(detail?.rules_file) ||
    bundle.purpose === "ids";

  return (
    <>
      <Identity icon={<Layers size={22} />} title={`${bundlePurpose(bundle.purpose)} bundle`}>
        <State tone={badge.tone}>{badge.label}</State>
        <span> · {escapeControl(bundle.name || bundle.id)}</span>
        {effectiveStatus?.built_at && <span> · {relativeTime(effectiveStatus.built_at)}</span>}
      </Identity>

      {detailError != null && (
        <Note severity="warning" title="Could not load live bundle status">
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
          <p>{escapeControl(effectiveStatus.error)}</p>
          {detail && <p>{failedBuildEffect(detail.previous)}</p>}
        </Note>
      )}

      {behindFeeds.length > 0 && (
        <Note severity="warning" title="Rebuild pending">
          <p>Newer entries waiting from: {behindFeeds.map(escapeControl).join(", ")}.</p>
        </Note>
      )}

      {/* Keep "Bundle details" and "Version" fact row intact for live-core E2E verification. */}
      <Section title="Bundle details">
        <FactList
          rows={[
            { label: "ID", value: escapeControl(bundle.id) },
            { label: "Feeds", value: fmt(bundle.feeds?.length ?? 0) },
            { label: "Version", value: headVersion },
            { label: "Last built", value: effectiveStatus?.built_at ? relativeTime(effectiveStatus.built_at) : "—" },
            ...(bundle.revision ? [{ label: "Revision", value: escapeControl(bundle.revision.slice(0, 16)) }] : []),
          ]}
        />
        {showSuricataLink && (
          <a className="text-link" {...go.link("ids", bundle.id)}>
            Suricata downloads <ArrowUpRight size={14} />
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

      {bundle.purpose !== "ids" && <BundleCheckName bundleId={bundle.id} head={effectiveStatus?.head} feeds={feeds} />}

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
              meta={memberRuleTypesSummary(feed, member)}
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
  go,
}: Readonly<{
  bundleId: string;
  detail: BundleDetail | undefined;
  go: Go;
}>) {
  const state = detail?.suricata_rules_state;
  if (detail?.suricata_rules_file && (state?.status === "ready" || state?.written_at)) {
    return <LiveSuricataCoverage bundleId={bundleId} go={go} />;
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
  const profilesQuery = useEntities("profiles");
  const statusesQuery = useBundleStatuses();
  const build = useBundleBuild(bundleId);
  const detailQuery = build.detailQuery;

  const bundles = bundlesQuery.data ?? [];
  const bundle = bundles.find((b): b is BundleDef & { id: string } => b.id === bundleId);
  const status = statusesQuery.data?.find((s) => s.bundle === bundleId);
  const detail = detailQuery.data;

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
            bundles={bundles}
            profiles={profilesQuery.data ?? []}
            go={go}
          />
        ),
      },
      ...(bundle.suricata_rules || detail?.suricata_rules_file
        ? [{ label: "Coverage" as const, content: <BundleCoverageTab bundleId={bundle.id} detail={detail} go={go} /> }]
        : []),
      { label: "History", content: <BundleVersionsPanel bundleId={bundle.id} /> },
      {
        label: "Settings",
        content: <BundleSettingsPanel key={bundle.id} bundle={bundle} feeds={feedsQuery.data ?? []} go={go} />,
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
