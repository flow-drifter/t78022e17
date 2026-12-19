import { useMemo, useRef, useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  Download,
  FileCode2,
  List,
  Plus,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { download } from "@/api/http";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useSettings } from "@/api/queries/core";
import { useDeleteEntity, useEntities, useModifyEntity, useSaveEntity } from "@/api/queries/entities";
import {
  useAcceptFeedRun,
  useDiscardFeedRun,
  useFeedEntries,
  useFeedFile,
  useFeedRuns,
  useFeedStatus,
  useFeedStatuses,
  useFeedSummaries,
  useImportFeed,
  useSaveFeedFile,
  type ImportFeedQuery,
} from "@/api/queries/lists";
import type { Category, FeedFormat, Mode } from "@/api/schema";
import type {
  BundleDef,
  EntryView,
  FeedDef,
  FeedStatus,
  MatchKindCounts,
  ProfileDef,
  RunRow,
} from "@/api/types";
import { ruleReach } from "@/features/bundles/rule";
import { bundlesOf, feedState, FEED_STATE, sum } from "@/features/feeds/state";
import { FEED_FORMATS } from "@/lib/feed-formats";
import { slugFromName } from "@/lib/ids";
import {
  DEFAULT_DOWNLOAD_MIB,
  EMPTY_SOURCE,
  HEAD_BYTES,
  hasSource,
  importBody,
  importSizeProblem,
  inspectFile,
  inspectImport,
  KIND_LABEL,
  type ImportSourceValue,
} from "@/lib/import-file";
import { CATEGORY, DOMAINS_AS, FEED_MODE, RULE_TYPE, UPDATE_GATE, UPDATE_KIND, UPDATE_STATUS } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  Action,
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
  type FactRow,
  type PanelItem,
} from "../../console/primitives";
import { fmt, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { useListPage } from "../../console/table";
import { relativeTime, timestamp } from "../../console/time";
import { feedFormatLabel } from "./download-url";
import { bundleTakesFeedRuleType, LivePermanentRule, type PermanentRuleType } from "./permanent-rule";
import { useLiveSession } from "./provider";
import { shouldSelectLiveRow } from "./resources";
import { LiveStartTrial } from "./trials";
import { mapWriteError } from "./write-feedback";

const ENTRIES_PAGE_LIMIT = 50;
const MIB = 1024 * 1024;
const FORMAT_OPTIONS = FEED_FORMATS.map((value) => ({ value, label: feedFormatLabel(value) }));
const CATEGORY_OPTIONS: { value: Category; label: string }[] = [
  { value: "security", label: CATEGORY.security?.label ?? "Security" },
  { value: "privacy", label: CATEGORY.privacy?.label ?? "Privacy" },
  { value: "mixed", label: CATEGORY.mixed?.label ?? "Mixed" },
];
const MODE_OPTIONS: { value: Mode; label: string }[] = [
  { value: "replace", label: FEED_MODE.replace?.label ?? "Replace" },
  { value: "aggregate", label: FEED_MODE.aggregate?.label ?? "Keep adding" },
  { value: "drop", label: FEED_MODE.drop?.label ?? "Not stored" },
];

function stateToneForFeed(state: ReturnType<typeof feedState>): string {
  if (state === "failing" || state === "rejected") return "red";
  if (state === "held" || state === "retry") return "amber";
  if (state === "busy") return "blue";
  if (state === "ok") return "green";
  return "gray";
}

function isoDayDaysAgo(days: number): string {
  return new Date(Date.now() - days * 86_400_000).toISOString().slice(0, 10);
}

function CreateManualFeedPanel({ go }: { go: Go }) {
  const { notify } = useLiveSession();
  const saveFeed = useSaveEntity("feeds");
  const [name, setName] = useState("");
  const [format, setFormat] = useState<FeedFormat>("adblock");
  const [category, setCategory] = useState<Category>("mixed");
  const [domainsAs, setDomainsAs] = useState<"exact" | "subdomains">("exact");

  const id = slugFromName(name);

  async function handleCreate() {
    if (!name.trim() || !id) throw new Error("Enter a feed name.");
    try {
      await saveFeed.mutateAsync({
        body: {
          id,
          name: name.trim(),
          format,
          category,
          enabled: true,
          ...(format === "plain" ? { format_options: { domains_as: domainsAs } } : {}),
        },
      });
      notify(`Created manual feed ${name.trim()}`);
      go("feeds", id);
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <PanelAction
      label="New feed"
      icon={<Plus size={15} />}
      title="New manual feed"
      submit="Create feed"
      submitDisabled={!name.trim() || !id}
      onOpen={() => {
        setName("");
        setFormat("adblock");
        setCategory("mixed");
        setDomainsAs("exact");
      }}
      apply={handleCreate}
    >
      <label className="field">
        <span>Name</span>
        <input value={name} maxLength={100} onChange={(e) => setName(e.target.value)} placeholder="My manual list" />
      </label>
      <div className="field">
        <span>Format</span>
        <Choice label="Format" value={format} options={FORMAT_OPTIONS} onChange={(v) => setFormat(v as FeedFormat)} />
      </div>
      {format === "plain" && (
        <div className="field">
          <span>Domain matching</span>
          <Choice
            label="Domain matching"
            value={domainsAs}
            options={[
              { value: "exact", label: DOMAINS_AS.exact?.label ?? "Exact" },
              { value: "subdomains", label: DOMAINS_AS.subdomains?.label ?? "Subdomains" },
            ]}
            onChange={(v) => setDomainsAs(v as "exact" | "subdomains")}
          />
        </div>
      )}
      <div className="field">
        <span>Category</span>
        <Choice
          label="Category"
          value={category}
          options={CATEGORY_OPTIONS}
          onChange={(v) => setCategory(v as Category)}
        />
      </div>
    </PanelAction>
  );
}

function buildImportQuery(
  feed: (FeedDef & { id: string }) | undefined,
  kind: ReturnType<typeof inspectImport>["kind"],
  declared: ReturnType<typeof inspectImport>["declared"] | undefined,
  opts: {
    name: string;
    format: FeedFormat;
    category: Category;
    replace: boolean;
    baseVersion?: string;
  },
): ImportFeedQuery {
  if (feed) {
    return {
      mode: opts.replace && !feed.provider ? "replace" : "merge",
      ...(opts.baseVersion ? { base_version: opts.baseVersion } : {}),
    };
  }
  const trimmedName = opts.name.trim();
  const slug = trimmedName ? slugFromName(trimmedName) : "";
  const isExportOrMisp = kind === "json-export" || kind === "misp-export" || kind === "misp-list" || kind === "file-export";
  return {
    ...(trimmedName ? { name: trimmedName } : {}),
    ...(slug ? { id: slug } : {}),
    ...(!isExportOrMisp && !declared?.format ? { format: opts.format } : {}),
    ...(!declared?.category ? { category: opts.category } : {}),
  };
}

function importStatusText(reading: boolean, source: ImportSourceValue): string | null {
  if (reading) return "Reading file…";
  if (!source.info) return null;
  const label = escapeControl(KIND_LABEL[source.info.kind]);
  if (source.file) return `Detected input: ${label} (${escapeControl(source.file.name)})`;
  return `Detected input: ${label}`;
}

function ImportFeedPanel({
  feed,
  go,
}: {
  feed?: FeedDef & { id: string };
  go: Go;
}) {
  const { notify } = useLiveSession();
  const settingsQuery = useSettings();
  const importFeed = useImportFeed();
  const [opened, setOpened] = useState(false);
  const fileQuery = useFeedFile(feed?.id, opened && Boolean(feed && !feed.provider));

  const [name, setName] = useState("");
  const [format, setFormat] = useState<FeedFormat>(feed?.format ?? "adblock");
  const [category, setCategory] = useState<Category>(feed?.category ?? "mixed");
  const [replace, setReplace] = useState(false);
  const [source, setSource] = useState<ImportSourceValue>(EMPTY_SOURCE);
  const [reading, setReading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [fileError, setFileError] = useState("");
  const choiceRef = useRef(0);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const maxMib = settingsQuery.data?.settings.feeds?.max_download_mib ?? DEFAULT_DOWNLOAD_MIB;
  const cap = { bytes: maxMib * MIB, fromSettings: Boolean(settingsQuery.data) };
  const loadingBaseVersion = Boolean(feed && !feed.provider) && fileQuery.isFetching;

  function invalidateSource() {
    choiceRef.current += 1;
    setReading(false);
    setSource(EMPTY_SOURCE);
    setFileError("");
    if (fileInputRef.current) fileInputRef.current.value = "";
  }

  async function handleFileSelect(file: File | undefined) {
    const token = ++choiceRef.current;
    setFileError("");
    if (!file) {
      setReading(false);
      setSource(EMPTY_SOURCE);
      return;
    }
    // Clear any prior file or pasted text immediately so stale content cannot be imported
    // while this file is being inspected or if inspection fails.
    setSource({ file, text: "", info: null });
    setReading(true);
    try {
      const info = await inspectFile(file);
      if (choiceRef.current !== token) return;
      const next: ImportSourceValue = { file, text: "", info };
      const sizeProblem = await importSizeProblem(next, cap);
      if (choiceRef.current !== token) return;
      if (sizeProblem) {
        setSource(EMPTY_SOURCE);
        setFileError(sizeProblem);
        if (fileInputRef.current) fileInputRef.current.value = "";
        return;
      }
      setSource(next);
    } catch (e) {
      if (choiceRef.current !== token) return;
      setSource(EMPTY_SOURCE);
      setFileError(errorMessage(e));
      if (fileInputRef.current) fileInputRef.current.value = "";
    } finally {
      if (choiceRef.current === token) setReading(false);
    }
  }

  function handleTextChange(text: string) {
    choiceRef.current += 1;
    setReading(false);
    setFileError("");
    if (fileInputRef.current) fileInputRef.current.value = "";
    setSource(
      text
        ? { file: null, text, info: inspectImport(text.slice(0, HEAD_BYTES), text.length <= HEAD_BYTES) }
        : EMPTY_SOURCE,
    );
  }

  async function handleImport() {
    if (reading || loadingBaseVersion || fileError || !hasSource(source)) {
      throw new Error("Choose a file or paste rules to import.");
    }
    setSubmitting(true);
    try {
      const sizeProblem = await importSizeProblem(source, cap);
      if (sizeProblem) throw new Error(sizeProblem);

      const { body, kind } = await importBody(source);
      const query = buildImportQuery(feed, kind, source.info?.declared, {
        name,
        format,
        category,
        replace,
        baseVersion: !feed?.provider && fileQuery.isSuccess ? fileQuery.data.version : undefined,
      });

      const result = await importFeed.mutateAsync({ id: feed?.id, body, query });
      notify(`Imported into ${result.feed}`);
      if (!feed) go("feeds", result.feed);
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    } finally {
      setSubmitting(false);
    }
  }

  const ready = hasSource(source) && !reading && !loadingBaseVersion && !fileError && !submitting && !importFeed.isPending;

  return (
    <PanelAction
      label={feed ? "Import" : "Import feed"}
      icon={<Upload size={15} />}
      title={feed ? `Import into ${escapeControl(feed.name || feed.id)}` : "Import new feed"}
      submit="Import"
      submitDisabled={!ready}
      onOpenChange={(nextOpen) => {
        setOpened(nextOpen);
        invalidateSource();
        if (nextOpen) {
          setName("");
          setFormat(feed?.format ?? "adblock");
          setCategory(feed?.category ?? "mixed");
          setReplace(false);
          if (feed && !feed.provider) void fileQuery.refetch();
        }
      }}
      apply={handleImport}
    >
      <p>Maximum file size: {fmt(maxMib)} MiB (up to 32× for Picket JSON exports).</p>
      {!feed && (
        <>
          <label className="field">
            <span>Feed name (optional for Picket/MISP exports)</span>
            <input value={name} maxLength={100} onChange={(e) => setName(e.target.value)} placeholder="Imported list" />
          </label>
          <div className="field">
            <span>Format (for plain list files)</span>
            <Choice
              label="Import format"
              value={format}
              options={FORMAT_OPTIONS}
              onChange={(v) => setFormat(v as FeedFormat)}
            />
          </div>
          <div className="field">
            <span>Category</span>
            <Choice
              label="Import category"
              value={category}
              options={CATEGORY_OPTIONS}
              onChange={(v) => setCategory(v as Category)}
            />
          </div>
        </>
      )}
      {feed && !feed.provider && <Toggle label="Replace existing entries" value={replace} onChange={setReplace} />}
      <label className="field">
        <span>Choose file</span>
        <input
          ref={fileInputRef}
          type="file"
          aria-label="Import file"
          disabled={submitting}
          onChange={(e) => {
            void handleFileSelect(e.target.files?.[0]);
          }}
        />
      </label>
      <label className="field">
        <span>Or paste content (list, Picket export, or MISP warninglist JSON)</span>
        <textarea
          rows={8}
          aria-label="Import content"
          disabled={submitting}
          value={source.text}
          onChange={(e) => handleTextChange(e.target.value)}
          placeholder="||example.org^"
        />
      </label>
      {fileError && <Note severity="warning">{fileError}</Note>}
      <small>
        <output>{importStatusText(reading, source)}</output>
      </small>
    </PanelAction>
  );
}

export function LiveFeedsPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  onSearchChange,
  go,
}: {
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
  go: Go;
}) {
  const feedsQuery = useEntities("feeds");
  const statusesQuery = useFeedStatuses();
  const [filter, setFilter] = useState<"all" | "provider" | "manual" | "held">("all");

  const feeds = feedsQuery.data ?? [];
  const statuses = useMemo(
    () => new Map((statusesQuery.data ?? []).map((s) => [s.feed, s])),
    [statusesQuery.data],
  );

  const needle = search.trim().toLowerCase();
  const visible = feeds.filter((f) => {
    const st = f.id ? statuses.get(f.id) : undefined;
    if (filter === "provider" && !f.provider) return false;
    if (filter === "manual" && f.provider) return false;
    if (filter === "held" && st?.pending_update?.status !== "held" && st?.pending_update?.status !== "rejected") {
      return false;
    }
    if (!needle) return true;
    return (
      (f.name ?? "").toLowerCase().includes(needle) ||
      (f.id ?? "").toLowerCase().includes(needle) ||
      (f.provider ?? "").toLowerCase().includes(needle)
    );
  });

  return (
    <>
      {feedsQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load feeds">
            <p>{errorMessage(feedsQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void feedsQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      <div className="record-tools">
        <ListSearch label="Search feeds" value={search} onChange={(e) => onSearchChange(e.target.value)} />
        <Choice
          small
          label="Filter feeds"
          value={filter}
          onChange={(v) => setFilter(v as "all" | "provider" | "manual" | "held")}
          options={[
            { value: "all", label: "All" },
            { value: "provider", label: "Provider" },
            { value: "manual", label: "Manual" },
            { value: "held", label: "Held / rejected" },
          ]}
        />
        <CreateManualFeedPanel go={go} />
        <ImportFeedPanel go={go} />
      </div>
      <div className="grid-scroll">
        <table aria-label="Feeds" className="grid feeds">
          <thead>
            <tr>
              <th>Feed</th>
              <th>Status</th>
              <th>Source</th>
              <th>Category</th>
              <th>Records</th>
              <th>Updated</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((f) => {
              const id = f.id ?? "";
              const st = statuses.get(id);
              const state = feedState(f, st);
              const total = sum(st?.totals);
              const sigs = st?.original_signatures ?? 0;
              const updated = st?.last_change ?? st?.latest_run?.updated_at;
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
                      <List size={16} />
                      <span>{escapeControl(f.name || id)}</span>
                    </a>
                  </td>
                  <td>
                    <State tone={stateToneForFeed(state)}>{state ? FEED_STATE[state].label : "—"}</State>
                  </td>
                  <td>{f.provider ? escapeControl(f.provider) : "Manual"}</td>
                  <td>{CATEGORY[f.category ?? "mixed"]?.label ?? escapeControl(f.category ?? "mixed")}</td>
                  <td>
                    {fmt(total)}
                    {sigs > 0 && <small className="muted"> (+{fmt(sigs)} IDS)</small>}
                  </td>
                  <td>{updated ? relativeTime(updated, undefined, { inline: true }) : "—"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {feedsQuery.isPending && <p className="log-empty">Loading feeds…</p>}
        {!feedsQuery.isPending && !feedsQuery.error && visible.length === 0 && (
          <p className="log-empty">No feeds found.</p>
        )}
      </div>
      <footer className="live-pager">
        <output>
          Showing {fmt(visible.length)} of {fmt(feeds.length)} {feeds.length === 1 ? "feed" : "feeds"}
        </output>
      </footer>
    </>
  );
}

function ActiveMatchKindsSection({
  counts,
  originalSignatures,
}: {
  counts: MatchKindCounts;
  originalSignatures: number;
}) {
  const rows: FactRow[] = [
    { label: "Exact domains", value: fmt(counts.dns_exact) },
    { label: "Domain suffixes", value: fmt(counts.dns_subdomains) },
    { label: "DNS wildcards / patterns", value: fmt(counts.dns_pattern) },
    { label: "Regular expressions (regex)", value: fmt(counts.dns_regex) },
    { label: "DNS rewrites", value: fmt(counts.dns_rewrite) },
    { label: "DNS exceptions", value: fmt(counts.dns_exception) },
    { label: "IP literals / ranges", value: `${fmt(counts.ip_literal)} / ${fmt(counts.ip_range)}` },
    {
      label: "Browser (network / cosmetic / other)",
      value: `${fmt(counts.browser_network)} / ${fmt(counts.browser_cosmetic)} / ${fmt(counts.browser_other)}`,
    },
    ...(originalSignatures > 0
      ? [{ label: "Original Suricata signatures", value: fmt(originalSignatures) }]
      : []),
  ];
  return (
    <Section title="Active entries by match kind">
      <FactList rows={rows} />
    </Section>
  );
}

function DailySummariesSection({ feedId }: { feedId: string }) {
  const [days, setDays] = useState(30);
  const from = useMemo(() => isoDayDaysAgo(days), [days]);
  const summariesQuery = useFeedSummaries(feedId, { from });
  const reversed = useMemo(() => (summariesQuery.data ?? []).slice().reverse(), [summariesQuery.data]);
  const { items, pager } = useListPage(reversed, "days", 14);

  return (
    <Section
      title="Daily change summaries"
      action={
        <Choice
          small
          label="Summary range"
          value={String(days)}
          onChange={(v) => setDays(Number(v))}
          options={[
            { value: "7", label: "7 days" },
            { value: "30", label: "30 days" },
            { value: "90", label: "90 days" },
          ]}
        />
      }
    >
      {summariesQuery.isPending && <p>Loading daily summaries…</p>}
      {summariesQuery.error && <Note severity="warning">{errorMessage(summariesQuery.error)}</Note>}
      {!summariesQuery.isPending && reversed.length === 0 && (
        <p className="muted">No daily summaries recorded in this window yet.</p>
      )}
      {items.length > 0 && (
        <>
          <div className="check-history">
            <ol>
              {items.map((row) => (
                <li key={row.day}>
                  <div className="row">
                    <strong>{escapeControl(row.day)}</strong>
                    <span>
                      {fmt(row.active_total)} active
                      {row.active_signatures > 0 ? ` · ${fmt(row.active_signatures)} IDS` : ""}
                    </span>
                  </div>
                  <div className="under">
                    +{fmt(row.added)} / -{fmt(row.removed)} · {fmt(row.applied_runs)} applied
                    {row.held_runs > 0 ? ` · ${fmt(row.held_runs)} held` : ""}
                    {row.rejected_runs > 0 ? ` · ${fmt(row.rejected_runs)} rejected` : ""}
                    {row.parse_errors > 0 ? ` · ${fmt(row.parse_errors)} parse errors` : ""}
                  </div>
                </li>
              ))}
            </ol>
          </div>
          {pager}
        </>
      )}
    </Section>
  );
}

function acceptOutcomeMessage(outcome: { state?: string; reason?: string | null; gate?: string | null }): {
  error?: string;
  notice?: string;
} {
  if (outcome.state === "accepted") return { notice: "Held update accepted" };
  if (outcome.state === "queued") return { notice: "Held update queued for re-evaluation" };
  if (outcome.state === "running") return { notice: "Held update is currently applying" };
  if (outcome.state === "rejected") {
    return { error: outcome.reason ? `Held update was rejected: ${outcome.reason}` : "Held update was rejected by another gate." };
  }
  return { notice: "Held update submitted" };
}

function FeedPendingUpdateBanner({
  pending,
  relatedAlertId,
  go,
}: {
  pending: NonNullable<FeedStatus["pending_update"]>;
  relatedAlertId: number | undefined;
  go: Go;
}) {
  const gateInfo = pending.gate ? UPDATE_GATE[pending.gate] : undefined;
  const when = pending.since ?? pending.downloaded_at;
  return (
    <Note
      severity={pending.status === "rejected" ? "critical" : "warning"}
      title={
        <>
          {pending.status === "rejected" ? "Update rejected" : "Update held"}
          {gateInfo ? ` · ${gateInfo.label}` : ""}
          {when ? <> · {relativeTime(when)}</> : null}
        </>
      }
      action={
        relatedAlertId !== undefined && (
          <a className="text-link" {...go.link("alerts", String(relatedAlertId))}>
            View alert
          </a>
        )
      }
    >
      <p>{escapeControl(pending.reason || gateInfo?.help || "The previous active version stays in use.")}</p>
    </Note>
  );
}

function FeedOverviewTab({
  feed,
  status,
  bundles,
  go,
}: {
  feed: FeedDef & { id: string };
  status: FeedStatus | undefined;
  bundles: readonly BundleDef[];
  go: Go;
}) {
  const { notify } = useLiveSession();
  const openAlertsQuery = useOpenAlerts();
  const acceptRun = useAcceptFeedRun();
  const discardRun = useDiscardFeedRun();
  const [actionError, setActionError] = useState("");

  const state = feedState(feed, status);
  const pending = status?.pending_update;
  const usedBundles = bundlesOf(feed.id, [...bundles]);
  const relatedAlert = (openAlertsQuery.data ?? []).find((a) => a.feed === feed.id);

  async function handleAccept() {
    if (!pending?.blob) return;
    setActionError("");
    try {
      const outcome = await acceptRun.mutateAsync({ id: feed.id, run: pending.run, blob: pending.blob });
      const msg = acceptOutcomeMessage(outcome);
      if (msg.error) {
        setActionError(msg.error);
        throw new Error(msg.error);
      }
      if (msg.notice) notify(msg.notice);
    } catch (e) {
      const message = mapWriteError(e).message;
      setActionError(message);
      throw new Error(message, { cause: e });
    }
  }

  async function handleDiscard() {
    if (!pending) return;
    setActionError("");
    try {
      await discardRun.mutateAsync({ id: feed.id, run: pending.run });
      notify("Pending update discarded");
    } catch (e) {
      const message = mapWriteError(e).message;
      setActionError(message);
      throw new Error(message, { cause: e });
    }
  }

  return (
    <>
      <Identity icon={<List size={22} />} title={escapeControl(feed.name || feed.id)}>
        <State tone={stateToneForFeed(state)}>{state ? FEED_STATE[state].label : "—"}</State>
        <span> · {feedFormatLabel(feed.format)}</span>
      </Identity>

      {actionError && <Note severity="warning">{actionError}</Note>}

      {pending && <FeedPendingUpdateBanner pending={pending} relatedAlertId={relatedAlert?.id} go={go} />}

      <QuickActions>
        {pending && pending.actions.includes("accept") && pending.blob && (
          <Action
            label="Accept update"
            title="Accept held update?"
            submit="Accept update"
            icon={<Check size={15} />}
            apply={handleAccept}
          >
            <p>Apply run #{pending.run} as the active version of {escapeControl(feed.name || feed.id)}.</p>
          </Action>
        )}
        {pending && (
          <Action label="Discard update" title="Discard pending update?" submit="Discard" apply={handleDiscard}>
            <p>Discard run #{pending.run}. The current active entries remain unchanged.</p>
          </Action>
        )}
        <LiveStartTrial feed={feed} go={go} />
      </QuickActions>

      <Section title="Details">
        <FactList
          rows={[
            { label: "ID", value: escapeControl(feed.id) },
            { label: "Format", value: feedFormatLabel(feed.format) },
            { label: "Category", value: CATEGORY[feed.category ?? "mixed"]?.label ?? escapeControl(feed.category ?? "mixed") },
            { label: "Source", value: feed.provider ? escapeControl(feed.provider) : "Manual" },
            ...(feed.file ? [{ label: "Provider file", value: escapeControl(feed.file) }] : []),
            { label: "Last change", value: status?.last_change ? timestamp(status.last_change) : "—" },
            {
              label: "24h decided / also matched",
              value: status ? `${fmt(status.hits_24h.decisive)} / ${fmt(status.hits_24h.also_matched)}` : "—",
            },
          ]}
        />
        {feed.provider && (
          <LinkRow go={go} page="providers" id={feed.provider} label={`Provider · ${escapeControl(feed.provider)}`} />
        )}
      </Section>

      {status && (
        <ActiveMatchKindsSection counts={status.active_by_kind} originalSignatures={status.original_signatures} />
      )}

      <Section title="Bundles using this feed">
        {usedBundles.length === 0 ? (
          <p className="muted">No bundle uses this feed.</p>
        ) : (
          usedBundles.map((b) => (
            <LinkRow
              key={b.id}
              go={go}
              page="bundles"
              id={b.id ?? ""}
              label={escapeControl(b.name || b.id || "")}
              meta={b.trial_profile ? "Trial" : (b.purpose ?? "block")}
            />
          ))
        )}
      </Section>

      <DailySummariesSection feedId={feed.id} />
    </>
  );
}

interface EditorSnapshot {
  content: string;
  version: string | undefined;
}

function isMissingManualFileError(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    error.status === 404 &&
    error.code === "not_found" &&
    error.message === "the feed has no file yet"
  );
}

function ManualFileEditorPanel({ feed }: { feed: FeedDef & { id: string } }) {
  const { notify } = useLiveSession();
  const [opened, setOpened] = useState(false);
  const [loadingOpen, setLoadingOpen] = useState(false);
  const fileQuery = useFeedFile(feed.id, opened && !feed.provider);
  const saveFile = useSaveFeedFile();
  const settingsQuery = useSettings();
  const [snapshot, setSnapshot] = useState<EditorSnapshot | null>(null);
  const [draft, setDraft] = useState<string | null>(null);
  const openRef = useRef(0);

  const isNewFile = isMissingManualFileError(fileQuery.error);
  const loadError = fileQuery.error && !isNewFile ? fileQuery.error : null;

  function loadFile() {
    const token = ++openRef.current;
    setLoadingOpen(true);
    void fileQuery.refetch().finally(() => {
      if (openRef.current === token) setLoadingOpen(false);
    });
  }

  // Capture the loaded content and version once per open session after the open refetch settles
  // so background refreshes cannot swap `baseVersion` underneath an operator's draft, while
  // treating Core's expected 404 on a new manual feed as an empty initial file and recovering if
  // an automatic refetch succeeds after an initial load error.
  if (opened && !snapshot && !loadingOpen && !fileQuery.isFetching && !loadError) {
    if (isNewFile) {
      setSnapshot({ content: "", version: undefined });
    } else if (fileQuery.isSuccess) {
      setSnapshot({
        content: fileQuery.data.content,
        version: fileQuery.data.version,
      });
    }
  }

  const maxMib = settingsQuery.data?.settings.feeds?.max_download_mib ?? DEFAULT_DOWNLOAD_MIB;
  const loaded = snapshot !== null;
  const effectiveText = draft ?? snapshot?.content ?? "";
  const externallyChanged = Boolean(
    snapshot &&
      !loadingOpen &&
      ((fileQuery.isSuccess && fileQuery.data.version !== snapshot.version) ||
        (isNewFile && snapshot.version !== undefined)),
  );

  async function handleSave() {
    if (!snapshot) throw new Error("Wait for the file to finish loading before saving.");
    const byteLen = new TextEncoder().encode(effectiveText).byteLength;
    if (byteLen > maxMib * MIB) {
      throw new Error(`File exceeds Core's ${maxMib} MiB limit.`);
    }
    try {
      await saveFile.mutateAsync({
        id: feed.id,
        content: effectiveText,
        baseVersion: snapshot.version,
      });
      setSnapshot(null);
      setDraft(null);
      notify("Feed file saved");
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <PanelAction
      label="Edit file"
      icon={<FileCode2 size={15} />}
      title={`Edit ${escapeControl(feed.name || feed.id)}`}
      submit="Save file"
      submitDisabled={!loaded || loadingOpen || Boolean(loadError) || saveFile.isPending}
      onOpenChange={(nextOpen) => {
        setOpened(nextOpen);
        setSnapshot(null);
        setDraft(null);
        if (nextOpen) {
          loadFile();
        } else {
          openRef.current += 1;
          setLoadingOpen(false);
        }
      }}
      apply={handleSave}
    >
      {(loadingOpen || fileQuery.isFetching) && !loaded && <p>Loading file…</p>}
      {!loadingOpen && loadError && (
        <Note
          severity="warning"
          title="Could not load file"
          action={
            <button
              type="button"
              className="text-link"
              onClick={() => {
                if (snapshot) void fileQuery.refetch();
                else loadFile();
              }}
            >
              Retry
            </button>
          }
        >
          <p>{errorMessage(loadError)}</p>
        </Note>
      )}
      {externallyChanged && (
        <Note
          severity="warning"
          title="File changed elsewhere"
          action={
            <button
              type="button"
              className="text-link"
              onClick={() => {
                if (fileQuery.isSuccess) {
                  setSnapshot({
                    content: fileQuery.data.content,
                    version: fileQuery.data.version,
                  });
                  setDraft(null);
                } else if (isNewFile) {
                  setSnapshot({ content: "", version: undefined });
                  setDraft(null);
                }
              }}
            >
              Load latest
            </button>
          }
        >
          <p>Another edit saved a newer version of this file. Saving now will be refused to protect it.</p>
        </Note>
      )}
      <p>Maximum size: {fmt(maxMib)} MiB. Saves check the file version to avoid overwriting concurrent edits.</p>
      <label className="field">
        <span>Rules</span>
        <textarea
          rows={14}
          aria-label="Manual feed rules"
          disabled={!loaded || loadingOpen || Boolean(loadError)}
          value={effectiveText}
          onChange={(e) => setDraft(e.target.value)}
        />
      </label>
    </PanelAction>
  );
}

function blockingReachForRuleType(
  feed: FeedDef & { id: string },
  bundles: readonly BundleDef[],
  profiles: readonly ProfileDef[],
  ruleType: PermanentRuleType,
) {
  const effectiveBundles = bundles.filter(
    (b) =>
      ((b.purpose ?? "block") === "block" || b.purpose === "allow") &&
      bundleTakesFeedRuleType(b, feed, feed.id, ruleType),
  );
  return ruleReach("block", feed.id, effectiveBundles, [...profiles]);
}

function FeedEntryRow({
  entry,
  dnsReach,
  ipReach,
}: {
  entry: EntryView;
  dnsReach: ReturnType<typeof ruleReach>;
  ipReach: ReturnType<typeof ruleReach>;
}) {
  const allowName = entry.permanent_allow_eligible ? entry.permanent_allow_name : undefined;
  const reach = entry.rule_type === "ip" ? ipReach : dnsReach;
  return (
    <tr>
      <td>
        <code>{escapeControl(entry.raw)}</code>
        {allowName && (
          <div>
            <LivePermanentRule action="allow" name={allowName} blockingReach={reach} />
          </div>
        )}
      </td>
      <td>
        <span>
          {escapeControl(entry.rule_type)} · {escapeControl(entry.effect)}
        </span>
        <div className="under">{escapeControl(entry.kind)}</div>
      </td>
      <td>
        <span>{escapeControl(entry.source)}</span>
        <div className="under">
          {relativeTime(entry.first_seen_at)}
          {entry.expires_at ? <> · expires {timestamp(entry.expires_at)}</> : null}
        </div>
      </td>
    </tr>
  );
}

function FeedRecordsTab({
  feed,
  bundles,
  profiles,
  go,
}: {
  feed: FeedDef & { id: string };
  bundles: readonly BundleDef[];
  profiles: readonly ProfileDef[];
  go: Go;
}) {
  const [search, setSearch] = useState("");
  const [ruleType, setRuleType] = useState<"" | "dns" | "ip" | "browser" | "suricata">("");
  const [cursorStack, setCursorStack] = useState<string[]>([]);
  const [exportError, setExportError] = useState("");

  const cursor = cursorStack.at(-1);
  const trimmed = search.trim();
  const entriesQuery = useFeedEntries(feed.id, {
    ...(trimmed ? { q: trimmed } : {}),
    ...(ruleType ? { rule_type: ruleType } : {}),
    ...(cursor ? { cursor } : {}),
    limit: ENTRIES_PAGE_LIMIT,
  });

  const dnsReach = useMemo(() => blockingReachForRuleType(feed, bundles, profiles, "dns"), [feed, bundles, profiles]);
  const ipReach = useMemo(() => blockingReachForRuleType(feed, bundles, profiles, "ip"), [feed, bundles, profiles]);
  const items = entriesQuery.data?.items ?? [];

  async function handleExport(asKind: "file" | "json") {
    setExportError("");
    try {
      await download(
        `/feeds/${encodeURIComponent(feed.id)}/export`,
        { as: asKind },
        `${feed.id}.${asKind === "json" ? "json" : "txt"}`,
      );
    } catch (e) {
      setExportError(errorMessage(e));
    }
  }

  return (
    <div className="feed-records">
      <div className="record-tools">
        <ListSearch
          label="Search records (literal or defanged)"
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setCursorStack([]);
          }}
        />
        <Choice
          small
          label="Record type"
          value={ruleType}
          onChange={(v) => {
            setRuleType(v as "" | "dns" | "ip" | "browser" | "suricata");
            setCursorStack([]);
          }}
          options={[
            { value: "", label: "All types" },
            { value: "dns", label: RULE_TYPE.dns?.label ?? "DNS" },
            { value: "ip", label: RULE_TYPE.ip?.label ?? "IP" },
            { value: "browser", label: RULE_TYPE.browser?.label ?? "Browser" },
            ...(feed.format === "suricata" ? [{ value: "suricata", label: "Suricata signatures" }] : []),
          ]}
        />
        {!feed.provider && <ManualFileEditorPanel feed={feed} />}
        <ImportFeedPanel feed={feed} go={go} />
        <button type="button" className="action secondary" onClick={() => void handleExport("file")}>
          <Download size={14} /> Export list
        </button>
        <button type="button" className="action secondary" onClick={() => void handleExport("json")}>
          <Download size={14} /> Export JSON
        </button>
      </div>

      {exportError && <Note severity="warning">{exportError}</Note>}
      {entriesQuery.error && (
        <Note severity="warning" title="Could not load records">
          <p>{errorMessage(entriesQuery.error)}</p>
        </Note>
      )}

      <div className="grid-scroll">
        <table aria-label="Feed records" className="grid records">
          <thead>
            <tr>
              <th>Rule</th>
              <th>Type · Effect</th>
              <th>Source · First seen</th>
            </tr>
          </thead>
          <tbody>
            {items.map((entry) => (
              <FeedEntryRow
                key={`${entry.rule_type}:${entry.id}:${entry.key}`}
                entry={entry}
                dnsReach={dnsReach}
                ipReach={ipReach}
              />
            ))}
          </tbody>
        </table>
        {entriesQuery.isPending && <p className="log-empty">Loading records…</p>}
        {!entriesQuery.isPending && items.length === 0 && <p className="log-empty">No matching records.</p>}
      </div>

      {(cursorStack.length > 0 || entriesQuery.data?.next_cursor) && (
        <div className="pager">
          <button
            type="button"
            className="icon"
            aria-label="Previous records page"
            disabled={cursorStack.length === 0}
            onClick={() => setCursorStack((prev) => prev.slice(0, -1))}
          >
            <ArrowLeft size={15} />
          </button>
          <button
            type="button"
            className="icon"
            aria-label="Next records page"
            disabled={!entriesQuery.data?.next_cursor}
            onClick={() => {
              const nextCursor = entriesQuery.data?.next_cursor;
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

function runCountsLine(row: RunRow): string {
  const added = sum(row.added);
  const removed = sum(row.removed);
  const parts = [`+${fmt(added)} / -${fmt(removed)}`];
  const parseErrors = row.parse?.errors ?? 0;
  if (parseErrors > 0) parts.push(`${fmt(parseErrors)} parse errors`);
  const sigAdded = row.sig_added ?? 0;
  const sigRemoved = row.sig_removed ?? 0;
  if (sigAdded > 0 || sigRemoved > 0) {
    parts.push(`IDS +${fmt(sigAdded)}/-${fmt(sigRemoved)}`);
  }
  return parts.join(" · ");
}

function FeedHistoryTab({ feedId }: { feedId: string }) {
  const runsQuery = useFeedRuns(feedId, { limit: 30 });
  if (runsQuery.isPending) return <p>Loading update history…</p>;
  if (runsQuery.error) {
    return (
      <Note severity="warning" title="Could not load update history">
        <p>{errorMessage(runsQuery.error)}</p>
      </Note>
    );
  }
  const runs = runsQuery.data.items;
  if (runs.length === 0) return <p className="muted">No updates recorded yet.</p>;
  return (
    <Section title="Update history">
      <div className="check-history">
        <ol>
          {runs.map((row) => {
            const statusKey = row.status ?? "";
            const kindKey = row.kind ?? "";
            const statusLabel = statusKey ? (UPDATE_STATUS[statusKey]?.label ?? escapeControl(statusKey)) : "Unknown";
            const kindLabel = kindKey ? (UPDATE_KIND[kindKey]?.label ?? escapeControl(kindKey)) : "Update";
            const gateLabel = row.gate ? (UPDATE_GATE[row.gate]?.label ?? escapeControl(row.gate)) : null;
            const when = row.updated_at ?? row.downloaded_at ?? row.confirmed_at;
            return (
              <li key={row.id}>
                <div className="row">
                  <span>
                    <strong>#{row.id}</strong> · {kindLabel}
                    {when ? <> · {timestamp(when)}</> : null}
                  </span>
                  <State tone={runStatusTone(statusKey)}>{statusLabel}</State>
                </div>
                <div className="under">
                  {runCountsLine(row)}
                  {gateLabel ? ` · Gate: ${gateLabel}` : ""}
                </div>
                {row.error && <div className="under">{escapeControl(row.error)}</div>}
              </li>
            );
          })}
        </ol>
      </div>
    </Section>
  );
}

interface FeedSettingsDraft {
  name?: string;
  enabled?: boolean;
  category?: Category;
  dnsMode?: Mode;
  ipMode?: Mode;
  browserMode?: Mode;
  suricataMode?: Mode;
  suricataExpire?: string;
}

function runStatusTone(statusKey: string): string {
  if (statusKey === "accepted") return "green";
  if (statusKey === "rejected") return "red";
  return "amber";
}

function applyFeedModesDraft(
  modes: FeedDef["modes"],
  isSuricata: boolean,
  draft: FeedSettingsDraft,
): FeedDef["modes"] {
  const nextModes = { ...modes };
  if (draft.dnsMode !== undefined) nextModes.dns = { ...modes?.dns, mode: draft.dnsMode };
  if (draft.ipMode !== undefined) nextModes.ip = { ...modes?.ip, mode: draft.ipMode };
  if (draft.browserMode !== undefined) nextModes.browser = { ...modes?.browser, mode: draft.browserMode };
  if (isSuricata && (draft.suricataMode !== undefined || draft.suricataExpire !== undefined)) {
    const sMode = draft.suricataMode ?? modes?.suricata?.mode ?? "replace";
    const sExp = (draft.suricataExpire ?? modes?.suricata?.expire_after ?? "").trim();
    nextModes.suricata = {
      mode: sMode,
      ...(sMode === "aggregate" && sExp ? { expire_after: sExp } : {}),
    };
  }
  return nextModes;
}

function hasModeDraftChanges(draft: FeedSettingsDraft): boolean {
  return (
    draft.dnsMode !== undefined ||
    draft.ipMode !== undefined ||
    draft.browserMode !== undefined ||
    draft.suricataMode !== undefined ||
    draft.suricataExpire !== undefined
  );
}

function applyFeedDraft(stored: FeedDef, feed: FeedDef, draft: FeedSettingsDraft): FeedDef {
  const next: FeedDef = { ...stored };
  if (draft.name !== undefined) next.name = draft.name.trim();
  if (draft.enabled !== undefined) next.enabled = draft.enabled;
  if (draft.category !== undefined) next.category = draft.category;
  if (hasModeDraftChanges(draft)) {
    next.modes = applyFeedModesDraft(stored.modes, feed.format === "suricata", draft);
  }
  return next;
}

function FeedSettingsTab({ feed, go }: { feed: FeedDef & { id: string }; go: Go }) {
  const { notify } = useLiveSession();
  const modifyFeed = useModifyEntity("feeds");
  const deleteFeed = useDeleteEntity("feeds");
  const [draft, setDraft] = useState<FeedSettingsDraft>({});

  const name = draft.name ?? feed.name ?? "";
  const enabled = draft.enabled ?? feed.enabled !== false;
  const category = draft.category ?? feed.category ?? "mixed";
  const dnsMode = draft.dnsMode ?? feed.modes?.dns?.mode ?? "replace";
  const ipMode = draft.ipMode ?? feed.modes?.ip?.mode ?? "replace";
  const browserMode = draft.browserMode ?? feed.modes?.browser?.mode ?? "replace";
  const suricataMode = draft.suricataMode ?? feed.modes?.suricata?.mode ?? "replace";
  const suricataExpire = draft.suricataExpire ?? feed.modes?.suricata?.expire_after ?? "";

  const dirty =
    (draft.name !== undefined && draft.name.trim() !== (feed.name ?? "").trim()) ||
    (draft.enabled !== undefined && draft.enabled !== (feed.enabled !== false)) ||
    (draft.category !== undefined && draft.category !== (feed.category ?? "mixed")) ||
    (draft.dnsMode !== undefined && draft.dnsMode !== (feed.modes?.dns?.mode ?? "replace")) ||
    (draft.ipMode !== undefined && draft.ipMode !== (feed.modes?.ip?.mode ?? "replace")) ||
    (draft.browserMode !== undefined && draft.browserMode !== (feed.modes?.browser?.mode ?? "replace")) ||
    (feed.format === "suricata" &&
      ((draft.suricataMode !== undefined && draft.suricataMode !== (feed.modes?.suricata?.mode ?? "replace")) ||
        (suricataMode === "aggregate" &&
          draft.suricataExpire !== undefined &&
          draft.suricataExpire.trim() !== (feed.modes?.suricata?.expire_after ?? "").trim())));

  async function handleSave() {
    try {
      await modifyFeed.mutateAsync({
        id: feed.id,
        change: (stored) => applyFeedDraft(stored, feed, draft),
      });
      setDraft({});
      notify("Feed saved");
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  async function handleDelete() {
    try {
      await deleteFeed.mutateAsync(feed.id);
      notify(`Deleted ${feed.name || feed.id}`);
      go("feeds");
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <>
      <InlineEdit dirty={dirty} cancel={() => setDraft({})} apply={handleSave}>
        <label className="field">
          <span>Name</span>
          <input value={name} maxLength={100} onChange={(e) => setDraft((d) => ({ ...d, name: e.target.value }))} />
        </label>
        <Toggle label="Enabled" value={enabled} onChange={(v) => setDraft((d) => ({ ...d, enabled: v }))} />
        <div className="field">
          <span>Category</span>
          <Choice
            label="Category"
            value={category}
            options={CATEGORY_OPTIONS}
            onChange={(v) => setDraft((d) => ({ ...d, category: v as Category }))}
          />
        </div>
        <div className="field">
          <span>DNS rules mode</span>
          <Choice
            label="DNS rules mode"
            value={dnsMode}
            options={MODE_OPTIONS}
            onChange={(v) => setDraft((d) => ({ ...d, dnsMode: v as Mode }))}
          />
        </div>
        <div className="field">
          <span>IP rules mode</span>
          <Choice
            label="IP rules mode"
            value={ipMode}
            options={MODE_OPTIONS}
            onChange={(v) => setDraft((d) => ({ ...d, ipMode: v as Mode }))}
          />
        </div>
        {feed.format === "adblock" && (
          <div className="field">
            <span>Browser rules mode</span>
            <Choice
              label="Browser rules mode"
              value={browserMode}
              options={MODE_OPTIONS}
              onChange={(v) => setDraft((d) => ({ ...d, browserMode: v as Mode }))}
            />
          </div>
        )}
        {feed.format === "suricata" && (
          <>
            <div className="field">
              <span>Original Suricata signatures</span>
              <Choice
                label="Original Suricata signatures"
                value={suricataMode}
                options={MODE_OPTIONS}
                onChange={(v) => setDraft((d) => ({ ...d, suricataMode: v as Mode }))}
              />
            </div>
            {suricataMode === "aggregate" && (
              <label className="field">
                <span>Signature expiry (e.g. 30d)</span>
                <input
                  value={suricataExpire}
                  placeholder="Optional duration (e.g. 30d)"
                  onChange={(e) => setDraft((d) => ({ ...d, suricataExpire: e.target.value }))}
                />
              </label>
            )}
          </>
        )}
      </InlineEdit>

      {!feed.system && (
        <QuickActions>
          <Action
            label="Delete feed"
            title="Delete this feed?"
            submit="Delete feed"
            danger
            deletesRecord
            icon={<Trash2 size={15} />}
            apply={handleDelete}
          >
            <p>Delete {escapeControl(feed.name || feed.id)}.</p>
          </Action>
        </QuickActions>
      )}
    </>
  );
}

export function LiveFeedInspector({
  feedId,
  tab,
  setTab,
  go,
  dismiss,
}: {
  feedId: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}) {
  const feedsQuery = useEntities("feeds");
  const bundlesQuery = useEntities("bundles");
  const profilesQuery = useEntities("profiles");
  const statusQuery = useFeedStatus(feedId);

  const feed = feedsQuery.data?.find((f): f is FeedDef & { id: string } => f.id === feedId);

  function renderContent() {
    if (feedsQuery.isPending) return <div className="tab-body"><p>Loading feed…</p></div>;
    if (feedsQuery.isError && !feed) {
      return (
        <div className="tab-body">
          <Note severity="critical" title="Could not load feed">
            <p>{errorMessage(feedsQuery.error)}</p>
          </Note>
        </div>
      );
    }
    if (!feed) {
      return (
        <div className="tab-body">
          <Note severity="warning" title="Feed not found">
            <p>Core has no feed named {escapeControl(feedId)}.</p>
          </Note>
        </div>
      );
    }

    const items: PanelItem[] = [
      {
        label: "Overview",
        content: <FeedOverviewTab feed={feed} status={statusQuery.data} bundles={bundlesQuery.data ?? []} go={go} />,
      },
      {
        label: "Records",
        content: (
          <FeedRecordsTab
            feed={feed}
            bundles={bundlesQuery.data ?? []}
            profiles={profilesQuery.data ?? []}
            go={go}
          />
        ),
      },
      { label: "History", content: <FeedHistoryTab feedId={feed.id} /> },
      { label: "Settings", content: <FeedSettingsTab key={feed.id} feed={feed} go={go} /> },
    ];
    return <Panels items={items} tab={tab} setTab={setTab} />;
  }

  return (
    <>
      <div className="panel-head">
        <strong>{escapeControl(feed?.name || feedId)}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">{renderContent()}</div>
    </>
  );
}
