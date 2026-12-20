import { useMemo, useRef, useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Download,
  FileCode2,
  List,
  Plus,
  Upload,
  X,
} from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { download } from "@/api/http";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useSettings } from "@/api/queries/core";
import { useEntities, useSaveEntity } from "@/api/queries/entities";
import {
  useFeedEntries,
  useFeedFile,
  useFeedStatus,
  useFeedStatuses,
  useImportFeed,
  useSaveFeedFile,
  type ImportFeedQuery,
} from "@/api/queries/lists";
import type { Category, FeedFormat } from "@/api/schema";
import type {
  BundleDef,
  EntryView,
  FeedDef,
  FeedStatus,
  MatchKindCounts,
  ProfileDef,
} from "@/api/types";
import { ruleReach } from "@/features/bundles/rule";
import { bundlesOf, feedState, FEED_STATE, importMismatch, sum } from "@/features/feeds/state";
import { FEED_FORMATS } from "@/lib/feed-formats";
import { generateEntityId } from "@/lib/ids";
import {
  DEFAULT_DOWNLOAD_MIB,
  declaresSettings,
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
import { CATEGORY, DOMAINS_AS, RULE_TYPE } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  Choice,
  FactList,
  Identity,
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
import { relativeTime, timestamp } from "../../console/time";
import { feedFormatLabel } from "./download-url";
import {
  DailySummariesSection,
  FeedHistoryTab,
  FeedPendingReviewActions,
  FeedPendingUpdateBanner,
} from "./feed-history";
import { FeedSettingsTab } from "./feed-settings";
import { bundleTakesFeedRuleType, LivePermanentRule, type PermanentRuleType } from "./permanent-rule";
import { useLiveSession } from "./provider";
import {
  InstallPresetPanel,
  PresetInstallOutcomeBanner,
  presetInstallToastMessage,
  type PresetInstallOutcome,
} from "./provider-presets";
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

function stateToneForFeed(state: ReturnType<typeof feedState>): string {
  if (state === "failing" || state === "rejected") return "red";
  if (state === "held" || state === "retry") return "amber";
  if (state === "busy") return "blue";
  if (state === "ok") return "green";
  return "gray";
}

function CreateManualFeedPanel({ go }: Readonly<{ go: Go }>) {
  const { notify } = useLiveSession();
  const saveFeed = useSaveEntity("feeds");
  const [generatedId, setGeneratedId] = useState(generateEntityId);
  const [name, setName] = useState("");
  const [format, setFormat] = useState<FeedFormat>("adblock");
  const [category, setCategory] = useState<Category>("mixed");
  const [domainsAs, setDomainsAs] = useState<"exact" | "subdomains">("exact");
  const [strictHostnames, setStrictHostnames] = useState(false);

  async function handleCreate() {
    const trimmedName = name.trim();
    if (!trimmedName) throw new Error("Enter a feed name.");
    const formatOptions = {
      ...(format === "plain" ? { domains_as: domainsAs } : {}),
      ...(strictHostnames ? { strict_hostnames: true } : {}),
    };
    try {
      await saveFeed.mutateAsync({
        body: {
          id: generatedId,
          name: trimmedName,
          format,
          category,
          enabled: true,
          ...(Object.keys(formatOptions).length > 0 ? { format_options: formatOptions } : {}),
        },
      });
      notify(`Created manual feed ${trimmedName}`);
      go("feeds", generatedId);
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
      submitDisabled={!name.trim()}
      onOpen={() => {
        setGeneratedId(generateEntityId());
        setName("");
        setFormat("adblock");
        setCategory("mixed");
        setDomainsAs("exact");
        setStrictHostnames(false);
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
      <Toggle
        label="Strict hostnames"
        help="Require valid IDNA2008 hostname literals when parsing entries."
        value={strictHostnames}
        onChange={setStrictHostnames}
      />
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

export function buildImportQuery(
  feed: (FeedDef & { id: string }) | undefined,
  kind: ReturnType<typeof inspectImport>["kind"],
  declared: ReturnType<typeof inspectImport>["declared"] | undefined,
  opts: {
    generatedId: string;
    name: string;
    format: FeedFormat;
    domainsAs?: "exact" | "subdomains";
    strictHostnames?: boolean;
    category: Category;
    categoryTouched?: boolean;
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
  const declares = declaresSettings(kind);
  const isExport = kind === "json-export" || kind === "misp-export" || kind === "file-export";
  const isBareList = !declares && kind !== "misp-list";
  const hasExplicitId = isExport || Boolean(declared?.id?.trim());
  const sendFormat = isBareList && !declared?.format;
  const sendCategory = !declared?.category && (!declares || Boolean(opts.categoryTouched));
  return {
    ...(trimmedName ? { name: trimmedName } : {}),
    ...(!hasExplicitId ? { id: opts.generatedId } : {}),
    ...(sendFormat ? { format: opts.format } : {}),
    ...(sendFormat && opts.format === "plain" && opts.domainsAs ? { domains_as: opts.domainsAs } : {}),
    ...(sendFormat && opts.strictHostnames ? { strict_hostnames: true } : {}),
    ...(sendCategory ? { category: opts.category } : {}),
  };
}

function importStatusText(reading: boolean, source: ImportSourceValue): string | null {
  if (reading) return "Reading file…";
  if (!source.info) return null;
  const label = escapeControl(KIND_LABEL[source.info.kind]);
  const suffix = source.info.partial ? " (full metadata will be checked on import)" : "";
  if (source.file) return `Detected input: ${label} (${escapeControl(source.file.name)})${suffix}`;
  return `Detected input: ${label}${suffix}`;
}

function ImportFeedPanel({
  feed,
  go,
}: Readonly<{
  feed?: FeedDef & { id: string };
  go: Go;
}>) {
  const { notify } = useLiveSession();
  const settingsQuery = useSettings();
  const importFeed = useImportFeed();
  const [opened, setOpened] = useState(false);
  const isManualExisting = Boolean(feed && !feed.provider);
  const fileQuery = useFeedFile(feed?.id, opened && isManualExisting);
  const mispStatusQuery = useFeedStatus(
    feed?.format === "misp-warninglist" ? feed.id : undefined,
    opened && feed?.format === "misp-warninglist",
  );

  const [generatedId, setGeneratedId] = useState(generateEntityId);
  const [name, setName] = useState("");
  const [format, setFormat] = useState<FeedFormat>(feed?.format ?? "adblock");
  const [domainsAs, setDomainsAs] = useState<"exact" | "subdomains">("exact");
  const [strictHostnames, setStrictHostnames] = useState(false);
  const [category, setCategory] = useState<Category>(feed?.category ?? "mixed");
  const [categoryTouched, setCategoryTouched] = useState(false);
  const [replace, setReplace] = useState(false);
  const [source, setSource] = useState<ImportSourceValue>(EMPTY_SOURCE);
  const [reading, setReading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [fileError, setFileError] = useState("");
  const choiceRef = useRef(0);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const maxMib = settingsQuery.data?.settings.feeds?.max_download_mib ?? DEFAULT_DOWNLOAD_MIB;
  const cap = useMemo(() => ({ bytes: maxMib * MIB, fromSettings: Boolean(settingsQuery.data) }), [maxMib, settingsQuery.data]);
  const loadingBaseVersion = isManualExisting && (fileQuery.isPending || fileQuery.isFetching);
  const fileNotFound = fileQuery.error instanceof ApiError && fileQuery.error.status === 404;
  const fileReadError = isManualExisting && Boolean(fileQuery.error) && !fileNotFound && !fileQuery.isSuccess;

  const runMispType = mispStatusQuery.data?.latest_run?.parse?.misp_type;
  const currentFileContent = fileQuery.data?.content;
  const currentMispType = useMemo(() => {
    if (feed?.format !== "misp-warninglist") return undefined;
    if (runMispType) return runMispType;
    if (currentFileContent) {
      return inspectImport(currentFileContent.slice(0, HEAD_BYTES), currentFileContent.length <= HEAD_BYTES).declared?.misp_type;
    }
    return undefined;
  }, [feed?.format, runMispType, currentFileContent]);

  const previewMismatch = useMemo(
    () => (source.info ? importMismatch(source.info.declared, feed, currentMispType) : null),
    [source.info, feed, currentMispType],
  );
  const previewDeclares = Boolean(source.info && declaresSettings(source.info.kind));
  const previewIsMisp = source.info?.kind === "misp-export" || source.info?.kind === "misp-list";
  const showBareListOptions = !feed && (!source.info || (!previewDeclares && !previewIsMisp));
  const showCategoryChoice = !feed && (!source.info || (!previewDeclares && !source.info.declared?.category));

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
    const token = ++choiceRef.current;
    setReading(false);
    setFileError("");
    if (fileInputRef.current) fileInputRef.current.value = "";
    if (!text) {
      setSource(EMPTY_SOURCE);
      return;
    }
    const next: ImportSourceValue = {
      file: null,
      text,
      info: inspectImport(text.slice(0, HEAD_BYTES), text.length <= HEAD_BYTES),
    };
    setSource(next);
    void importSizeProblem(next, cap).then((sizeProblem) => {
      if (choiceRef.current === token && sizeProblem) {
        setFileError(sizeProblem);
      }
    });
  }

  async function handleImport() {
    if (fileReadError) {
      throw new Error("Retry loading the current file version before importing.");
    }
    if (reading || loadingBaseVersion || fileError || !hasSource(source)) {
      throw new Error("Choose a file or paste rules to import.");
    }
    if (previewMismatch) {
      throw new Error(previewMismatch);
    }
    setSubmitting(true);
    try {
      const sizeProblem = await importSizeProblem(source, cap);
      if (sizeProblem) throw new Error(sizeProblem);

      const { body, kind, declared } = await importBody(source);
      const fullMismatch = importMismatch(declared, feed, currentMispType);
      if (fullMismatch) throw new Error(fullMismatch);

      const query = buildImportQuery(feed, kind, declared, {
        generatedId,
        name,
        format,
        domainsAs,
        strictHostnames,
        category,
        categoryTouched,
        replace,
        baseVersion: isManualExisting && fileQuery.isSuccess ? fileQuery.data.version : undefined,
      });

      const result = await importFeed.mutateAsync({ id: feed?.id, body, query });
      notify(`Imported into ${result.feed}`);
      if (!feed) go("feeds", result.feed);
    } catch (e) {
      if (isManualExisting && e instanceof ApiError && e.status === 409) {
        void fileQuery.refetch();
      }
      throw new Error(mapWriteError(e).message, { cause: e });
    } finally {
      setSubmitting(false);
    }
  }

  const ready =
    hasSource(source) &&
    !reading &&
    !loadingBaseVersion &&
    !fileReadError &&
    !fileError &&
    !previewMismatch &&
    !submitting &&
    !importFeed.isPending;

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
          setGeneratedId(generateEntityId());
          setName("");
          setFormat(feed?.format ?? "adblock");
          setDomainsAs("exact");
          setStrictHostnames(false);
          setCategory(feed?.category ?? "mixed");
          setCategoryTouched(false);
          setReplace(false);
          if (isManualExisting) void fileQuery.refetch();
        }
      }}
      apply={handleImport}
    >
      <p>Maximum file size: {fmt(maxMib)} MiB (up to 32× for Picket JSON exports).</p>
      {fileReadError && (
        <Note
          severity="warning"
          title="Could not check current file version"
          action={
            <button type="button" className="text-link" onClick={() => void fileQuery.refetch()}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(fileQuery.error)}</p>
        </Note>
      )}
      {!feed && (
        <>
          <label className="field">
            <span>
              {source.info?.declared?.id
                ? `Feed name (optional; export declares "${escapeControl(source.info.declared.name || source.info.declared.id)}")`
                : "Feed name (optional for Picket exports)"}
            </span>
            <input value={name} maxLength={100} onChange={(e) => setName(e.target.value)} placeholder="Imported list" />
          </label>
          {showBareListOptions && (
            <>
              <div className="field">
                <span>Format (for plain list files)</span>
                <Choice
                  label="Import format"
                  value={format}
                  options={FORMAT_OPTIONS}
                  onChange={(v) => setFormat(v as FeedFormat)}
                />
              </div>
              {format === "plain" && (
                <div className="field">
                  <span>Domain matching</span>
                  <Choice
                    label="Import domain matching"
                    value={domainsAs}
                    options={[
                      { value: "exact", label: DOMAINS_AS.exact?.label ?? "The name itself" },
                      { value: "subdomains", label: DOMAINS_AS.subdomains?.label ?? "The name and its subdomains" },
                    ]}
                    onChange={(v) => setDomainsAs(v as "exact" | "subdomains")}
                  />
                </div>
              )}
              <Toggle
                label="Strict hostnames"
                help="Require valid IDNA2008 hostname literals when parsing entries."
                value={strictHostnames}
                onChange={setStrictHostnames}
              />
            </>
          )}
          {showCategoryChoice && (
            <div className="field">
              <span>Category</span>
              <Choice
                label="Import category"
                value={category}
                options={CATEGORY_OPTIONS}
                onChange={(v) => {
                  setCategory(v as Category);
                  setCategoryTouched(true);
                }}
              />
            </div>
          )}
        </>
      )}
      {isManualExisting && (
        <>
          <Toggle label="Replace existing entries" value={replace} onChange={setReplace} />
          {replace && (
            <Note severity="warning">
              <p>
                Replacing overwrites every existing rule and comment in {escapeControl(feed?.name || feed?.id || "")}.
              </p>
            </Note>
          )}
        </>
      )}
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
      {(fileError || previewMismatch) && (
        <Note severity="warning">
          <p>{fileError || previewMismatch}</p>
        </Note>
      )}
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
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
  go: Go;
}>) {
  const feedsQuery = useEntities("feeds");
  const statusesQuery = useFeedStatuses();
  const { notify } = useLiveSession();
  const [filter, setFilter] = useState<"all" | "provider" | "manual" | "held">("all");
  const [presetOutcome, setPresetOutcome] = useState<PresetInstallOutcome | null>(null);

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
        <InstallPresetPanel
          onInstalled={(outcome) => {
            setPresetOutcome(outcome);
            notify(presetInstallToastMessage(outcome));
          }}
        />
        <CreateManualFeedPanel go={go} />
        <ImportFeedPanel go={go} />
      </div>
      {presetOutcome && (
        <PresetInstallOutcomeBanner
          outcome={presetOutcome}
          go={go}
          onDismiss={() => setPresetOutcome(null)}
        />
      )}
      <div className="grid-scroll">
        <table aria-label="Feeds" className="grid feeds">
          <thead>
            <tr>
              <th>Feed</th>
              <th className="col-status">Status</th>
              <th className="col-secondary">Source</th>
              <th className="col-secondary">Category</th>
              <th className="col-secondary">Records</th>
              <th className="col-time">Updated</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((f) => {
              const id = f.id ?? "";
              const st = statuses.get(id);
              const state = feedState(f, st);
              const total = sum(st?.totals);
              const sigs = st?.original_signatures ?? 0;
              const updated = st?.last_change;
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
                  <td className="col-secondary">{f.provider ? escapeControl(f.provider) : "Manual"}</td>
                  <td className="col-secondary">{CATEGORY[f.category ?? "mixed"]?.label ?? escapeControl(f.category ?? "mixed")}</td>
                  <td className="col-secondary">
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
}: Readonly<{
  counts: MatchKindCounts;
  originalSignatures: number;
}>) {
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

function manualSavedFileValue(status: FeedStatus | undefined) {
  if (!status?.saved_at) return "Not saved yet";
  const shortVersion = status.version ? status.version.slice(0, 8) : null;
  const differsFromActive = !status.last_change || status.saved_at !== status.last_change;
  return (
    <>
      {timestamp(status.saved_at)}
      {shortVersion ? <> · <code>{escapeControl(shortVersion)}</code></> : null}
      {differsFromActive && (
        <small className="muted"> ({status.last_change ? "newer than active run" : "not active"})</small>
      )}
    </>
  );
}

function activeEntriesLabel(status: FeedStatus | undefined): string {
  if (!status) return "—";
  const total = fmt(sum(status.totals));
  const sigs = status.original_signatures;
  return sigs > 0 ? `${total} (+${fmt(sigs)} IDS)` : total;
}

function buildFeedDetailRows(feed: FeedDef & { id: string }, status: FeedStatus | undefined): FactRow[] {
  const isManual = !feed.provider;
  const sourceRows: FactRow[] = isManual
    ? [{ label: "Saved file", value: manualSavedFileValue(status) }]
    : [
        ...(feed.file ? [{ label: "Provider file", value: escapeControl(feed.file) }] : []),
        { label: "Last check", value: status?.last_check ? relativeTime(status.last_check) : "—" },
        { label: "Last download", value: status?.last_download ? timestamp(status.last_download) : "—" },
        { label: "Next check", value: status?.next_check ? timestamp(status.next_check) : "—" },
      ];
  return [
    { label: "ID", value: escapeControl(feed.id) },
    { label: "Format", value: feedFormatLabel(feed.format) },
    { label: "Category", value: CATEGORY[feed.category ?? "mixed"]?.label ?? escapeControl(feed.category ?? "mixed") },
    { label: "Source", value: feed.provider ? escapeControl(feed.provider) : "Manual" },
    ...sourceRows,
    { label: "Active entries", value: activeEntriesLabel(status) },
    { label: "Last change", value: status?.last_change ? timestamp(status.last_change) : "—" },
    {
      label: "24h decided / also matched",
      value: status ? `${fmt(status.hits_24h.decisive)} / ${fmt(status.hits_24h.also_matched)}` : "—",
    },
  ];
}

function FeedOverviewTab({
  feed,
  status,
  bundles,
  go,
  onInspectRun,
}: Readonly<{
  feed: FeedDef & { id: string };
  status: FeedStatus | undefined;
  bundles: readonly BundleDef[];
  go: Go;
  onInspectRun: (runId: number) => void;
}>) {
  const openAlertsQuery = useOpenAlerts();
  const [actionError, setActionError] = useState("");

  const state = feedState(feed, status);
  const pending = status?.pending_update;
  const usedBundles = bundlesOf(feed.id, [...bundles]);
  const relatedAlert = (openAlertsQuery.data ?? []).find((a) => a.feed === feed.id);
  const isManual = !feed.provider;
  const detailRows = buildFeedDetailRows(feed, status);

  return (
    <>
      <Identity icon={<List size={22} />} title={escapeControl(feed.name || feed.id)}>
        <State tone={stateToneForFeed(state)}>{state ? FEED_STATE[state].label : "—"}</State>
        <span> · {feedFormatLabel(feed.format)}</span>
      </Identity>

      {actionError && <Note severity="warning">{actionError}</Note>}

      {isManual && status?.manual_retry_at && (
        <Note severity="warning" title="Manual save retry scheduled">
          <p>Core will retry reading the saved file at {timestamp(status.manual_retry_at)}.</p>
        </Note>
      )}

      {pending && (
        <FeedPendingUpdateBanner
          pending={pending}
          relatedAlertId={relatedAlert?.id}
          go={go}
          onInspectRun={onInspectRun}
        />
      )}

      <QuickActions>
        {pending && (
          <FeedPendingReviewActions
            feedId={feed.id}
            feedLabel={feed.name || feed.id}
            pending={pending}
            onError={setActionError}
          />
        )}
        <LiveStartTrial feed={feed} go={go} />
      </QuickActions>

      <Section title="Details">
        <FactList rows={detailRows} />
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

function ManualFileEditorPanel({ feed }: Readonly<{ feed: FeedDef & { id: string } }>) {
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
}: Readonly<{
  entry: EntryView;
  dnsReach: ReturnType<typeof ruleReach>;
  ipReach: ReturnType<typeof ruleReach>;
}>) {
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
}: Readonly<{
  feed: FeedDef & { id: string };
  bundles: readonly BundleDef[];
  profiles: readonly ProfileDef[];
  go: Go;
}>) {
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

export function LiveFeedInspector({
  feedId,
  tab,
  setTab,
  go,
  dismiss,
}: Readonly<{
  feedId: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}>) {
  const feedsQuery = useEntities("feeds");
  const bundlesQuery = useEntities("bundles");
  const profilesQuery = useEntities("profiles");
  const statusQuery = useFeedStatus(feedId);
  const [selectedRun, setSelectedRun] = useState<{ feedId: string; runId: number } | null>(null);

  const feed = feedsQuery.data?.find((f): f is FeedDef & { id: string } => f.id === feedId);
  const selectedRunId = selectedRun?.feedId === feedId ? selectedRun.runId : null;

  function renderContent() {
    if (feedsQuery.isPending) return <div className="tab-body"><p data-settings-loading="true">Loading feed…</p></div>;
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
        content: (
          <FeedOverviewTab
            feed={feed}
            status={statusQuery.data}
            bundles={bundlesQuery.data ?? []}
            go={go}
            onInspectRun={(runId) => {
              setSelectedRun({ feedId: feed.id, runId });
              setTab("History");
            }}
          />
        ),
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
      {
        label: "History",
        content: (
          <FeedHistoryTab
            key={feed.id}
            feedId={feed.id}
            selectedRunId={selectedRunId}
            onSelectRun={(runId) => setSelectedRun(runId === null ? null : { feedId: feed.id, runId })}
          />
        ),
      },
      {
        label: "Settings",
        content: (
          <FeedSettingsTab
            key={feed.id}
            feed={feed}
            status={statusQuery.data}
            active={tab === "Settings"}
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
        <strong>{escapeControl(feed?.name || feedId)}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">{renderContent()}</div>
    </>
  );
}
