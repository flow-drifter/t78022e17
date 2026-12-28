import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Dialog } from "@base-ui/react/dialog";
import { Popover } from "@base-ui/react/popover";
import {
  ArrowLeft,
  Check,
  ChevronDown,
  Download,
  FileCode2,
  FileIcon,
  List,
  Pencil,
  Plus,
  RefreshCw,
  Upload,
  X,
} from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { download } from "@/api/http";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useSettings } from "@/api/queries/core";
import { useEntities, useSaveEntity } from "@/api/queries/entities";
import {
  useAcceptFeedRun,
  useCheckProviderNow,
  useDiscardFeedRun,
  useFeedEntries,
  useFeedExportSize,
  useFeedFile,
  useFeedFormats,
  useFeedStatus,
  useFeedStatuses,
  useImportFeed,
  type ImportFeedQuery,
} from "@/api/queries/lists";
import type { Category, ExportSize, FeedFormat, PolicyOption } from "@/api/schema";
import type {
  Alert,
  BundleDef,
  EntryView,
  FeedDef,
  FeedStatus,
  FormatInfo,
  MatchKindCounts,
  PendingUpdate,
  ProfileDef,
} from "@/api/types";
import { ruleReach, type RuleReach } from "@/features/bundles/rule";
import { feedState, FEED_STATE, hasHeldOrRejected, importMismatch, sum } from "@/features/feeds/state";
import { FEED_FORMATS, formatOptionKeys } from "@/lib/feed-formats";
import { formatBytes } from "@/lib/format";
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
import { CATEGORY, DOMAINS_AS, options, POLICY_OPTION, RULE_TYPE } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  Action,
  Choice,
  FactList,
  Identity,
  LinkRow,
  ListSearch,
  Note,
  PanelAction,
  Panels,
  Pop,
  QuickActions,
  Section,
  State,
  Toggle,
  UnavailableAction,
  type FactRow,
  type PanelItem,
  type PanelLauncher,
} from "../../console/primitives";
import { fmt, type Go, type LinkProps, type LiveFilters, type SelectTab } from "../../console/routes";
import { CursorPagination } from "../../console/table";
import { relativeTime, timestamp } from "../../console/time";
import { ListCount, Loading } from "./loading";
import { feedFormatLabel } from "./download-url";
import {
  acceptOutcomeMessage,
  DailySummariesSection,
  FeedHistoryTab,
  FeedParserAction,
  FeedParserNote,
  FeedPendingUpdateBanner,
  IncludedFilesNote,
  NothingForDnsNote,
} from "./feed-history";
import { applicableModesForFeed, type FeedModeKey, FeedSettingsTab, MODE_LABELS } from "./feed-settings";
import { FeedUsesSummary } from "./feed-uses";
import { asRecord, decisionTone } from "./helpers";
import { confirmDiscardLineEdits, type TrackedManualSave } from "./manual-file";
import { ManualFileEditorPanel, ManualLinesEditor, ManualSaveOutcomeBanner, type ManualRuleTarget } from "./manual-lines";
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
import { RecordRow, RecordTable } from "./record-table";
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
  if (state === "failing" || state === "rejected" || state === "change_rejected") return "red";
  if (state === "held" || state === "change_held" || state === "retry") return "amber";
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
      ...(formatOptionKeys(format).includes("domains_as") ? { domains_as: domainsAs } : {}),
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
      {formatOptionKeys(format).includes("domains_as") && (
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

function defaultPolicyOptionsForFormat(format: FeedFormat): readonly string[] {
  if (format === "adblock") return ["redirects", "client_rules", "browser_changes"];
  if (format === "hosts") return ["redirects"];
  return [];
}

interface ImportQueryOptions {
  generatedId: string;
  name: string;
  format: FeedFormat;
  domainsAs?: "exact" | "subdomains";
  strictHostnames?: boolean;
  redirects?: PolicyOption;
  clientRules?: PolicyOption;
  browserChanges?: PolicyOption;
  policyOptions?: readonly string[];
  category: Category;
  categoryTouched?: boolean;
  replace: boolean;
  baseVersion?: string;
}

function applyBareListQueryFields(
  query: Record<string, string | boolean | undefined>,
  opts: ImportQueryOptions,
) {
  query.format = opts.format;
  if (formatOptionKeys(opts.format).includes("domains_as") && opts.domainsAs) query.domains_as = opts.domainsAs;
  if (opts.strictHostnames) query.strict_hostnames = true;
  const supportedPolicies = opts.policyOptions ?? defaultPolicyOptionsForFormat(opts.format);
  if (supportedPolicies.includes("redirects") && opts.redirects === "drop") query.redirects = "drop";
  if (supportedPolicies.includes("client_rules") && opts.clientRules === "drop") query.client_rules = "drop";
  if (supportedPolicies.includes("browser_changes") && opts.browserChanges === "drop") {
    query.browser_changes = "drop";
  }
}

export function buildImportQuery(
  feed: (FeedDef & { id: string }) | undefined,
  kind: ReturnType<typeof inspectImport>["kind"],
  declared: ReturnType<typeof inspectImport>["declared"] | undefined,
  opts: ImportQueryOptions,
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
  const query: Record<string, string | boolean | undefined> = {};
  if (trimmedName) query.name = trimmedName;
  if (!hasExplicitId) query.id = opts.generatedId;
  if (sendFormat) applyBareListQueryFields(query, opts);
  if (sendCategory) query.category = opts.category;
  return query;
}

function importStatusText(reading: boolean, source: ImportSourceValue): string | null {
  if (reading) return "Reading file…";
  if (!source.info) return null;
  const label = escapeControl(KIND_LABEL[source.info.kind]);
  const suffix = source.info.partial ? " (full metadata will be checked on import)" : "";
  if (source.file) return `Detected input: ${label} (${escapeControl(source.file.name)})${suffix}`;
  return `Detected input: ${label}${suffix}`;
}

const IMPORT_POLICY_CHOICES = options(POLICY_OPTION);

function BareListImportOptions({
  format,
  onFormatChange,
  domainsAs,
  onDomainsAsChange,
  strictHostnames,
  onStrictHostnamesChange,
  supportedPolicyOptions,
  redirects,
  onRedirectsChange,
  clientRules,
  onClientRulesChange,
  browserChanges,
  onBrowserChangesChange,
}: Readonly<{
  format: FeedFormat;
  onFormatChange: (next: FeedFormat) => void;
  domainsAs: "exact" | "subdomains";
  onDomainsAsChange: (next: "exact" | "subdomains") => void;
  strictHostnames: boolean;
  onStrictHostnamesChange: (next: boolean) => void;
  supportedPolicyOptions: readonly string[];
  redirects: PolicyOption;
  onRedirectsChange: (next: PolicyOption) => void;
  clientRules: PolicyOption;
  onClientRulesChange: (next: PolicyOption) => void;
  browserChanges: PolicyOption;
  onBrowserChangesChange: (next: PolicyOption) => void;
}>) {
  return (
    <>
      <div className="field">
        <span>Format (for plain list files)</span>
        <Choice
          label="Import format"
          value={format}
          options={FORMAT_OPTIONS}
          onChange={(v) => onFormatChange(v as FeedFormat)}
        />
      </div>
      {formatOptionKeys(format).includes("domains_as") && (
        <div className="field">
          <span>Domain matching</span>
          <Choice
            label="Import domain matching"
            value={domainsAs}
            options={[
              { value: "exact", label: DOMAINS_AS.exact?.label ?? "The name itself" },
              { value: "subdomains", label: DOMAINS_AS.subdomains?.label ?? "The name and its subdomains" },
            ]}
            onChange={(v) => onDomainsAsChange(v as "exact" | "subdomains")}
          />
        </div>
      )}
      <Toggle
        label="Strict hostnames"
        help="Require valid IDNA2008 hostname literals when parsing entries."
        value={strictHostnames}
        onChange={onStrictHostnamesChange}
      />
      {supportedPolicyOptions.includes("redirects") && (
        <div className="field">
          <span>Redirects</span>
          <Choice
            label="Import redirects policy"
            value={redirects}
            options={IMPORT_POLICY_CHOICES}
            onChange={(v) => onRedirectsChange(v as PolicyOption)}
          />
        </div>
      )}
      {supportedPolicyOptions.includes("client_rules") && (
        <div className="field">
          <span>Client-specific rules</span>
          <Choice
            label="Import client-specific rules policy"
            value={clientRules}
            options={IMPORT_POLICY_CHOICES}
            onChange={(v) => onClientRulesChange(v as PolicyOption)}
          />
        </div>
      )}
      {supportedPolicyOptions.includes("browser_changes") && (
        <div className="field">
          <span>Browser scriptlets and changes</span>
          <Choice
            label="Import browser changes policy"
            value={browserChanges}
            options={IMPORT_POLICY_CHOICES}
            onChange={(v) => onBrowserChangesChange(v as PolicyOption)}
          />
        </div>
      )}
    </>
  );
}

function resolveCurrentMispType(
  feed: FeedDef | undefined,
  runMispType: string | null | undefined,
  currentFileContent: string | undefined,
): string | undefined {
  if (feed?.format !== "misp-warninglist") return undefined;
  if (runMispType) return runMispType;
  if (!currentFileContent) return undefined;
  return inspectImport(currentFileContent.slice(0, HEAD_BYTES), currentFileContent.length <= HEAD_BYTES).declared?.misp_type;
}

function importPanelVisibility(feed: FeedDef | undefined, info: ImportSourceValue["info"]) {
  if (feed) return { showBareListOptions: false, showCategoryChoice: false };
  if (!info) return { showBareListOptions: true, showCategoryChoice: true };
  const declares = declaresSettings(info.kind);
  const isMisp = info.kind === "misp-export" || info.kind === "misp-list";
  return {
    showBareListOptions: !declares && !isMisp,
    showCategoryChoice: !declares && !info.declared?.category,
  };
}

/**
 * The rule types the exported feed doesn't store: a new feed made from the export doesn't either, and
 * an existing feed keeps its own modes, so a line that gives two rules can add one of them there.
 */
function ImportModesNote({
  info,
  feed,
  formats,
}: Readonly<{ info: ImportSourceValue["info"]; feed?: FeedDef; formats?: readonly FormatInfo[] }>) {
  const modes = asRecord(info?.declared?.modes);
  const format = (feed?.format ?? info?.declared?.format) as FeedFormat | undefined;
  const formatInfo = formats?.find((f) => f.format === format);
  const dropped = applicableModesForFeed(format, undefined, formatInfo).filter((k) => asRecord(modes[k]).mode === "drop");
  // An import into a provider feed adds only the types that feed keeps adding to.
  const adds = (k: FeedModeKey) => {
    const mode = feed?.modes?.[k]?.mode ?? (k === "browser" ? "drop" : "replace");
    return feed?.provider ? mode === "aggregate" : mode !== "drop";
  };
  const listed = feed ? dropped.filter(adds) : dropped;
  if (!listed.length) return null;
  const names = (keys: readonly FeedModeKey[]) => keys.map((k) => MODE_LABELS[k]).join(", ");
  const types = names(listed);
  // core leaves out a line for the DNS or IP rule it would add, never for its browser rule.
  const kept = listed.filter((k) => format === "adblock" && (k === "dns" || k === "ip"));
  const added = listed.filter((k) => !kept.includes(k));
  return feed ? (
    <Note severity="warning">
      <p>
        Stored in this feed, but not in the exported one: {types}.
        {kept.length > 0 && ` Lines that would add these are left out: ${names(kept)}.`}
        {added.length > 0 && ` The import may add some of these: ${names(added)}.`}
      </p>
    </Note>
  ) : (
    <Note>
      <p>Not stored in the new feed, as in the exported one: {types}. You can change this in its settings.</p>
    </Note>
  );
}

function ImportFeedPanel({
  launcher,
  feed,
  go,
}: Readonly<{
  launcher?: PanelLauncher;
  feed?: FeedDef & { id: string };
  go: Go;
}>) {
  const { notify } = useLiveSession();
  const settingsQuery = useSettings();
  const formatsQuery = useFeedFormats();
  const importFeed = useImportFeed();
  const [opened, setOpened] = useState(false);
  const isManualExisting = Boolean(feed && !feed.provider);
  const fileQuery = useFeedFile(feed?.id, opened && isManualExisting);
  const mispStatusQuery = useFeedStatus(feed?.format === "misp-warninglist" ? feed.id : undefined, {
    enabled: opened && feed?.format === "misp-warninglist",
  });

  const [generatedId, setGeneratedId] = useState(generateEntityId);
  const [name, setName] = useState("");
  const [format, setFormat] = useState<FeedFormat>(feed?.format ?? "adblock");
  const [domainsAs, setDomainsAs] = useState<"exact" | "subdomains">("exact");
  const [strictHostnames, setStrictHostnames] = useState(false);
  const [redirects, setRedirects] = useState<PolicyOption>("keep");
  const [clientRules, setClientRules] = useState<PolicyOption>("keep");
  const [browserChanges, setBrowserChanges] = useState<PolicyOption>("keep");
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
  const currentMispType = useMemo(
    () => resolveCurrentMispType(feed, runMispType, currentFileContent),
    [feed, runMispType, currentFileContent],
  );

  const previewMismatch = useMemo(
    () => (source.info ? importMismatch(source.info.declared, feed, currentMispType) : null),
    [source.info, feed, currentMispType],
  );
  const { showBareListOptions, showCategoryChoice } = importPanelVisibility(feed, source.info);
  const selectedFormatInfo = formatsQuery.data?.find((f) => f.format === format);
  const supportedPolicyOptions = selectedFormatInfo?.policy_options ?? defaultPolicyOptionsForFormat(format);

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
    void importSizeProblem(next, cap)
      .then((sizeProblem) => {
        if (choiceRef.current === token && sizeProblem) {
          setFileError(sizeProblem);
        }
      })
      .catch(() => {});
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
        redirects,
        clientRules,
        browserChanges,
        policyOptions: supportedPolicyOptions,
        category,
        categoryTouched,
        replace,
        baseVersion: isManualExisting && fileQuery.isSuccess ? fileQuery.data.version : undefined,
      });

      const result = await importFeed.mutateAsync({ id: feed?.id, body, query });
      const leftOut = result.left_out ? `; lines left out: ${fmt(result.left_out)}` : "";
      notify(`Imported into ${result.feed}${leftOut}`);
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
      launcher={launcher}
      label="Import feed"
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
          setRedirects("keep");
          setClientRules("keep");
          setBrowserChanges("keep");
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
            <BareListImportOptions
              format={format}
              onFormatChange={setFormat}
              domainsAs={domainsAs}
              onDomainsAsChange={setDomainsAs}
              strictHostnames={strictHostnames}
              onStrictHostnamesChange={setStrictHostnames}
              supportedPolicyOptions={supportedPolicyOptions}
              redirects={redirects}
              onRedirectsChange={setRedirects}
              clientRules={clientRules}
              onClientRulesChange={setClientRules}
              browserChanges={browserChanges}
              onBrowserChangesChange={setBrowserChanges}
            />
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
      <ImportModesNote info={source.info} feed={feed} formats={formatsQuery.data} />
      {Boolean(source.info?.declared?.left_out) && (
        <Note severity="warning">
          <p>
            Browser rules left out of this export: {fmt(source.info?.declared?.left_out ?? 0)}. Their lines would also bring
            back a DNS or IP rule that the exported feed doesn&apos;t have.
          </p>
        </Note>
      )}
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

type FeedShowFilter = "all" | "provider" | "manual" | "unused" | "attention" | "held";
type FeedCategoryFilter = "" | Category;

function asFeedShowFilter(value: string | undefined): FeedShowFilter {
  if (
    value === "provider" ||
    value === "manual" ||
    value === "unused" ||
    value === "attention" ||
    value === "held"
  ) {
    return value;
  }
  return "all";
}

function asFeedCategoryFilter(value: string | undefined): FeedCategoryFilter {
  if (value === "security" || value === "privacy" || value === "mixed") return value;
  return "";
}

function feedNeedsAttention(feed: FeedDef, status: FeedStatus | undefined): boolean {
  const tone = stateToneForFeed(feedState(feed, status));
  return tone === "red" || tone === "amber";
}

function feedEmptyListMessage(params: {
  showFilter: FeedShowFilter;
  statusesPending: boolean;
  statusesError: unknown;
  statusesLoaded: boolean;
  bundlesPending: boolean;
  bundlesError: unknown;
  bundlesLoaded: boolean;
}): ReactNode {
  if ((params.showFilter === "held" || params.showFilter === "attention") && !params.statusesLoaded) {
    if (params.statusesPending) return <Loading layout="list">Loading feed statuses…</Loading>;
    if (params.statusesError) return <p className="log-empty">Feed statuses could not be loaded. Retry above to filter by status.</p>;
  }
  if (params.showFilter === "unused" && !params.bundlesLoaded) {
    if (params.bundlesPending) return <Loading layout="list">Loading bundle membership…</Loading>;
    if (params.bundlesError) return <p className="log-empty">Bundle membership could not be loaded. Retry above to filter unused feeds.</p>;
  }
  return <p className="log-empty">No feeds found.</p>;
}

export function LiveFeedsPage({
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
  const feedsQuery = useEntities("feeds");
  const bundlesQuery = useEntities("bundles");
  const statusesQuery = useFeedStatuses();
  const { notify } = useLiveSession();
  const [presetOutcome, setPresetOutcome] = useState<PresetInstallOutcome | null>(null);
  const [localShow, setLocalShow] = useState<FeedShowFilter>("all");
  const [localCategory, setLocalCategory] = useState<FeedCategoryFilter>("");

  const showFilter = onRouteChange ? asFeedShowFilter(filters?.show) : localShow;
  const categoryFilter = onRouteChange ? asFeedCategoryFilter(filters?.category) : localCategory;

  function updateFeedFilter(key: "show" | "category", value: string) {
    if (!onRouteChange) {
      if (key === "show") setLocalShow(asFeedShowFilter(value));
      else setLocalCategory(asFeedCategoryFilter(value));
      return;
    }
    const nextShow = key === "show" ? asFeedShowFilter(value) : showFilter;
    const nextCategory = key === "category" ? asFeedCategoryFilter(value) : categoryFilter;
    const nextFilters: LiveFilters = { ...filters };
    if (nextShow === "all") Reflect.deleteProperty(nextFilters, "show");
    else nextFilters.show = nextShow;
    if (!nextCategory) Reflect.deleteProperty(nextFilters, "category");
    else nextFilters.category = nextCategory;
    onRouteChange({ filters: Object.keys(nextFilters).length > 0 ? nextFilters : undefined });
  }

  const feeds = feedsQuery.data ?? [];
  const statusesLoaded = statusesQuery.data !== undefined;
  const bundlesLoaded = bundlesQuery.data !== undefined;
  const statuses = useMemo(
    () => new Map((statusesQuery.data ?? []).map((s) => [s.feed, s])),
    [statusesQuery.data],
  );
  const usedFeedIds = useMemo(() => {
    const ids = new Set<string>();
    for (const b of bundlesQuery.data ?? []) {
      for (const m of b.feeds ?? []) {
        if (m.feed) ids.add(m.feed);
      }
    }
    return ids;
  }, [bundlesQuery.data]);

  const statusBlocked = (showFilter === "held" || showFilter === "attention") && !statusesLoaded;
  const bundlesBlocked = showFilter === "unused" && !bundlesLoaded;

  const needle = search.trim().toLowerCase();
  const visible =
    statusBlocked || bundlesBlocked
      ? []
      : feeds.filter((f) => {
          const id = f.id ?? "";
          const st = id ? statuses.get(id) : undefined;
          if (showFilter === "provider" && !f.provider) return false;
          if (showFilter === "manual" && f.provider) return false;
          if (showFilter === "unused" && usedFeedIds.has(id)) return false;
          if (showFilter === "attention" && !feedNeedsAttention(f, st)) return false;
          if (showFilter === "held" && !hasHeldOrRejected(st)) return false;
          if (categoryFilter && (f.category ?? "mixed") !== categoryFilter) return false;
          if (!needle) return true;
          return (
            (f.name ?? "").toLowerCase().includes(needle) ||
            id.toLowerCase().includes(needle) ||
            (f.provider ?? "").toLowerCase().includes(needle)
          );
        });

  const emptyMessage = feedEmptyListMessage({
    showFilter,
    statusesPending: statusesQuery.isPending,
    statusesError: statusesQuery.error,
    statusesLoaded,
    bundlesPending: bundlesQuery.isPending,
    bundlesError: bundlesQuery.error,
    bundlesLoaded,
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
      {statusesQuery.error && (
        <div className="log-gap" role="alert">
          <Note
            severity="warning"
            title={
              statusesLoaded
                ? "Could not refresh feed statuses — showing last loaded values"
                : "Could not load feed statuses"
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
      {bundlesQuery.error && showFilter === "unused" && (
        <div className="log-gap" role="alert">
          <Note
            severity="warning"
            title={
              bundlesLoaded
                ? "Could not refresh bundle membership — showing last loaded values"
                : "Could not load bundle membership"
            }
            action={
              <button type="button" className="text-link" onClick={() => void bundlesQuery.refetch()}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(bundlesQuery.error)}</p>
          </Note>
        </div>
      )}
      <div className="record-tools">
        <ListSearch label="Search feeds" value={search} onChange={(e) => onSearchChange(e.target.value)} />
        <Choice
          small
          label="Filter feeds"
          value={showFilter}
          onChange={(v) => updateFeedFilter("show", v)}
          options={[
            { value: "all", label: "All" },
            { value: "provider", label: "Provider" },
            { value: "manual", label: "Manual" },
            { value: "unused", label: "Unused" },
            { value: "attention", label: "Needs attention" },
            { value: "held", label: "Held / rejected" },
          ]}
        />
        <Choice
          small
          label="Filter by category"
          value={categoryFilter}
          onChange={(v) => updateFeedFilter("category", v)}
          options={[{ value: "", label: "All categories" }, ...CATEGORY_OPTIONS]}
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
              const total = st ? sum(st.totals) : null;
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
                    {total !== null ? (
                      <>
                        {fmt(total)}
                        {sigs > 0 && <small className="muted"> (+{fmt(sigs)} IDS)</small>}
                      </>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td>{updated ? relativeTime(updated, undefined, { inline: true }) : "—"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {feedsQuery.isPending && <Loading layout="list">Loading feeds…</Loading>}
        {!feedsQuery.isPending && !feedsQuery.error && visible.length === 0 && emptyMessage}
      </div>
      <footer className="live-pager">
        <ListCount pending={feedsQuery.isPending || (statusBlocked && statusesQuery.isPending) || (bundlesBlocked && bundlesQuery.isPending)}>
          Showing {fmt(visible.length)} of {fmt(feeds.length)} {feeds.length === 1 ? "feed" : "feeds"}
        </ListCount>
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
        ...(status?.last_error ? [{ label: "Last error", value: escapeControl(status.last_error) }] : []),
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

function matchesHeldUpdateAlert(alert: Alert, feedId: string, pendingRun: number): boolean {
  if (alert.kind !== "feed_held" || alert.feed !== feedId) return false;
  if (!alert.details || typeof alert.details !== "object" || Array.isArray(alert.details)) return false;
  const details = alert.details as Record<string, unknown>;
  if (typeof details.run === "number") return details.run === pendingRun;
  const nested = details.pending_update;
  if (nested && typeof nested === "object" && !Array.isArray(nested)) {
    const nestedRun = (nested as Record<string, unknown>).run;
    if (typeof nestedRun === "number") return nestedRun === pendingRun;
  }
  return false;
}

function acceptInFlightReason(accept: string | null | undefined): string | null {
  if (accept === "running") return "Accepted update is applying now.";
  if (accept === "queued") return "Accepted update is queued. It is applied when it can run.";
  return null;
}

function checkProviderDisabledReason(feed: FeedDef, status: FeedStatus | undefined): ReactNode {
  if (feed.enabled === false) {
    return "Enable this feed in Settings before checking its provider.";
  }
  if (status?.paused_until) {
    return <>Provider checks are paused until {timestamp(status.paused_until, undefined, { inline: true })}.</>;
  }
  return undefined;
}

function PendingCheckProviderControl({
  disabledReason,
  pending,
  onCheck,
}: Readonly<{
  disabledReason: ReactNode;
  pending: boolean;
  onCheck: () => void;
}>) {
  if (disabledReason) {
    return (
      <UnavailableAction reason={disabledReason}>
        <RefreshCw size={14} /> Check provider now
      </UnavailableAction>
    );
  }
  return (
    <button type="button" className="action secondary" disabled={pending} onClick={onCheck}>
      <RefreshCw size={14} /> {pending ? "Checking…" : "Check provider now"}
    </button>
  );
}

function FeedPendingActions({
  feed,
  status,
  pending,
  onActionError,
}: Readonly<{
  feed: FeedDef & { id: string };
  status: FeedStatus | undefined;
  pending: PendingUpdate;
  onActionError: (message: string | null) => void;
}>) {
  const { notify } = useLiveSession();
  const acceptRun = useAcceptFeedRun();
  const discardRun = useDiscardFeedRun();
  const checkProvider = useCheckProviderNow();
  const [pinnedAccept, setPinnedAccept] = useState<{ run: number; blob: string } | null>(null);
  const [pinnedDiscard, setPinnedDiscard] = useState<number | null>(null);

  const inFlightReason = acceptInFlightReason(pending.accept);
  const canAccept = pending.actions.includes("accept") && Boolean(pending.blob);
  const canDiscard = pending.actions.includes("discard");
  const canCheckNow = pending.actions.includes("check_now") && Boolean(feed.provider);
  const acceptTarget = pinnedAccept ?? (pending.blob ? { run: pending.run, blob: pending.blob } : null);
  const discardTarget = pinnedDiscard ?? pending.run;
  const acceptSuperseded = pinnedAccept !== null && pinnedAccept.run !== pending.run;
  const discardSuperseded = pinnedDiscard !== null && pinnedDiscard !== pending.run;

  async function handleAccept() {
    if (!acceptTarget) return;
    onActionError(null);
    try {
      const outcome = await acceptRun.mutateAsync({
        id: feed.id,
        run: acceptTarget.run,
        blob: acceptTarget.blob,
      });
      const msg = acceptOutcomeMessage(outcome);
      if (msg.error) {
        onActionError(msg.error);
        throw new Error(msg.error);
      }
      if (msg.notice) notify(msg.notice);
    } catch (e) {
      const message = mapWriteError(e).message;
      onActionError(message);
      throw new Error(message, { cause: e });
    }
  }

  async function handleDiscard() {
    onActionError(null);
    try {
      await discardRun.mutateAsync({ id: feed.id, run: discardTarget });
      notify("Pending update discarded");
    } catch (e) {
      const message = mapWriteError(e).message;
      onActionError(message);
      throw new Error(message, { cause: e });
    }
  }

  async function handleCheckProvider() {
    if (!feed.provider) return;
    onActionError(null);
    try {
      await checkProvider.mutateAsync(feed.provider);
      notify(`Check requested for ${feed.provider}`);
    } catch (e) {
      onActionError(mapWriteError(e).message);
    }
  }

  const checkDisabledReason = checkProviderDisabledReason(feed, status);

  return (
    <>
      {canAccept &&
        (inFlightReason ? (
          <UnavailableAction reason={inFlightReason}>
            <Check size={15} /> Accept update
          </UnavailableAction>
        ) : (
          <Action
            label="Accept update"
            title="Accept held update?"
            submit="Accept update"
            icon={<Check size={15} />}
            onOpenChange={(open) => {
              setPinnedAccept(open && pending.blob ? { run: pending.run, blob: pending.blob } : null);
              if (!open) onActionError(null);
            }}
            apply={handleAccept}
          >
            <p>
              Apply run #{acceptTarget?.run ?? pending.run} as the active version of{" "}
              {escapeControl(feed.name || feed.id)}.
            </p>
            {acceptSuperseded && (
              <Note severity="warning">
                <p>
                  A newer pending update (run #{pending.run}) arrived while this confirmation was open. Submitting will
                  still target run #{pinnedAccept.run} and be refused if superseded.
                </p>
              </Note>
            )}
          </Action>
        ))}
      {canDiscard &&
        (pending.accept === "running" ? (
          <UnavailableAction reason={inFlightReason}>Discard update</UnavailableAction>
        ) : (
          <Action
            label="Discard update"
            title="Discard pending update?"
            submit="Discard"
            onOpenChange={(open) => {
              setPinnedDiscard(open ? pending.run : null);
              if (!open) onActionError(null);
            }}
            apply={handleDiscard}
          >
            <p>Discard run #{discardTarget}. The current active entries remain unchanged.</p>
            {discardSuperseded && (
              <Note severity="warning">
                <p>
                  A newer pending update (run #{pending.run}) arrived while this confirmation was open. Submitting will
                  still target run #{pinnedDiscard}.
                </p>
              </Note>
            )}
          </Action>
        ))}
      {canCheckNow && (
        <PendingCheckProviderControl
          disabledReason={checkDisabledReason}
          pending={checkProvider.isPending}
          onCheck={() => void handleCheckProvider()}
        />
      )}
    </>
  );
}

function FeedOverviewTab({
  feed,
  status,
  statusError,
  statusPending,
  onRetryStatus,
  go,
  onInspectRun,
}: Readonly<{
  feed: FeedDef & { id: string };
  status: FeedStatus | undefined;
  statusError: unknown;
  statusPending: boolean;
  onRetryStatus: () => void;
  go: Go;
  onInspectRun: (runId: number) => void;
}>) {
  const openAlertsQuery = useOpenAlerts();
  const [actionErrorState, setActionErrorState] = useState<{ run: number | undefined; message: string } | null>(null);

  const state = feedState(feed, status);
  const pending = status?.pending_update;
  const relatedAlert = pending
    ? (openAlertsQuery.data ?? []).find((a) => matchesHeldUpdateAlert(a, feed.id, pending.run))
    : undefined;
  const isManual = !feed.provider;
  const actionError =
    actionErrorState && actionErrorState.run === pending?.run ? actionErrorState.message : "";

  // Refresh feed status while an accepted update is queued or running so it converges without reload.
  useFeedStatus(feed.id, {
    enabled: Boolean(pending?.accept),
    refetchInterval: pending?.accept ? 2000 : false,
  });
  const detailRows = buildFeedDetailRows(feed, status);

  return (
    <>
      <Identity icon={<List size={22} />} title={escapeControl(feed.name || feed.id)}>
        <State tone={stateToneForFeed(state)}>{state ? FEED_STATE[state].label : "—"}</State>
        <span> · {feedFormatLabel(feed.format)}</span>
      </Identity>

      {statusPending && <Loading>Loading feed status…</Loading>}
      {statusError != null && (
        <Note
          severity="warning"
          title={status ? "Could not refresh feed status" : "Could not load feed status"}
          action={
            <button type="button" className="text-link" onClick={onRetryStatus}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(statusError)}</p>
        </Note>
      )}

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
      {status?.parser && <FeedParserNote parser={status.parser} onInspectRun={onInspectRun} />}
      {status?.nothing_for_dns && <NothingForDnsNote />}
      <IncludedFilesNote includes={status?.includes} />

      <QuickActions>
        {pending && (
          <FeedPendingActions
            feed={feed}
            status={status}
            pending={pending}
            onActionError={(message) =>
              setActionErrorState(message ? { run: pending.run, message } : null)
            }
          />
        )}
        {/* Keyed by run, so an open confirmation never approves another one. */}
        {status?.parser && (
          <FeedParserAction key={`${feed.id}-${status.parser.replay?.id ?? ""}`} feedId={feed.id} parser={status.parser} />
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

      <FeedUsesSummary feed={feed} go={go} />

      <DailySummariesSection feedId={feed.id} />
    </>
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

type EditRule = (raw: string, button: HTMLButtonElement) => void;

function feedEffectTone(entry: EntryView) {
  if (entry.disabled) return "muted";
  return ["allow", "block", "rewrite"].includes(entry.effect) ? decisionTone(entry.effect) : "muted";
}

function FeedEntryDetails({ entry, reach, edit }: Readonly<{ entry: EntryView; reach: RuleReach; edit?: EditRule }>) {
  const allowName = entry.permanent_allow_eligible ? entry.permanent_allow_name : undefined;
  const effect = entry.disabled ? "disabled by its publisher" : escapeControl(entry.effect);
  const rows: FactRow[] = [
    {
      label: "Type · Effect",
      value: <>{escapeControl(entry.rule_type)} · <span className={feedEffectTone(entry)}>{effect}</span></>,
    },
    { label: "Kind", value: escapeControl(entry.kind) },
    { label: "Source", value: escapeControl(entry.source) },
    { label: "First seen", value: relativeTime(entry.first_seen_at) },
  ];
  if (entry.last_seen_at && entry.last_seen_at !== entry.first_seen_at) {
    rows.push({ label: "Last seen", value: relativeTime(entry.last_seen_at) });
  }
  if (entry.dropped_at) rows.push({ label: "Left source", value: timestamp(entry.dropped_at) });
  if (entry.expires_at) rows.push({ label: "Expires", value: timestamp(entry.expires_at) });
  else if (entry.dropped_at) rows.push({ label: "Retention", value: "Kept indefinitely" });

  return (
    <div className="feed-entry-details">
      <FactList rows={rows} />
      <div className="line-tools">
        {edit && entry.source === "manual" && !entry.dropped_at && !entry.disabled && (
          <button type="button" className="text-link" onClick={(event) => edit(entry.raw, event.currentTarget)}>
            <Pencil size={14} /> Edit rule
          </button>
        )}
        {allowName && <LivePermanentRule action="allow" name={allowName} blockingReach={reach} />}
      </div>
    </div>
  );
}

function FeedEntryTable({
  items,
  dnsReach,
  ipReach,
  edit,
}: Readonly<{ items: readonly EntryView[]; dnsReach: RuleReach; ipReach: RuleReach; edit?: EditRule }>) {
  const [expanded, setExpanded] = useState<string | null>(null);
  return (
    <RecordTable label="Feed records" heading="Rule · Effect">
      {items.map((entry) => {
        const key = `${entry.rule_type}:${entry.id}:${entry.key}`;
        const open = expanded === key;
        const effect = entry.disabled ? "disabled" : escapeControl(entry.effect);
        return (
          <RecordRow key={key}>
            <button type="button" className="feed-entry" aria-expanded={open} onClick={() => setExpanded(open ? null : key)}>
              <code>{escapeControl(entry.raw)}</code>
              <small className={feedEffectTone(entry)}>{effect}</small>
              <ChevronDown size={15} aria-hidden />
            </button>
            {open && <FeedEntryDetails entry={entry} reach={entry.rule_type === "ip" ? ipReach : dnsReach} edit={edit} />}
          </RecordRow>
        );
      })}
    </RecordTable>
  );
}

function exportSizeWarning(size: ExportSize | undefined): string | null {
  if (!size) return null;
  const fileOver = size.file_bytes > size.file_cap;
  const jsonOver = size.json_bytes > size.body_cap;
  if (!fileOver && !jsonOver) return null;
  const parts: string[] = [];
  if (fileOver) {
    parts.push(
      `estimated list file (${formatBytes(size.file_bytes)}) exceeds Core's ${formatBytes(size.file_cap)} reimport file limit`,
    );
  }
  if (jsonOver) {
    parts.push(
      `estimated JSON export (${formatBytes(size.json_bytes)}) exceeds Core's ${formatBytes(size.body_cap)} reimport body limit`,
    );
  }
  return `Large export (${fmt(size.entries)} entries): ${parts.join("; ")}. Exports still download, but reimporting them into Core will be refused unless limits are raised.`;
}

function useFeedExport(feedId: string) {
  const [activeKind, setActiveKind] = useState<"file" | "json" | null>(null);
  const [progress, setProgress] = useState<{ received: number; total: number | null } | null>(null);
  const [statusMessage, setStatusMessage] = useState("");
  const [errorState, setErrorState] = useState<{ kind: "file" | "json"; message: string } | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => () => abortRef.current?.abort(), []);

  async function start(asKind: "file" | "json") {
    if (activeKind !== null) return;
    setErrorState(null);
    setStatusMessage("");
    setProgress({ received: 0, total: null });
    setActiveKind(asKind);
    const controller = new AbortController();
    abortRef.current = controller;
    try {
      await download(
        `/feeds/${encodeURIComponent(feedId)}/export`,
        { as: asKind },
        `${feedId}.${asKind === "json" ? "json" : "txt"}`,
        {
          signal: controller.signal,
          onProgress: (received, total) => setProgress({ received, total }),
        },
      );
      setStatusMessage(asKind === "json" ? "JSON export downloaded." : "List export downloaded.");
    } catch (e) {
      const cancelled =
        controller.signal.aborted ||
        (e instanceof DOMException && e.name === "AbortError") ||
        (e instanceof ApiError && e.code === "aborted");
      if (cancelled) {
        setStatusMessage("Export cancelled.");
      } else {
        setErrorState({ kind: asKind, message: mapWriteError(e).message });
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setActiveKind(null);
        setProgress(null);
      }
    }
  }

  function cancel() {
    abortRef.current?.abort();
  }

  return { activeKind, progress, statusMessage, errorState, start, cancel };
}

type FeedRecordRuleType = "" | "dns" | "ip" | "browser" | "suricata";

function exportProgressMessage(progress: { received: number; total: number | null } | null): string {
  if (!progress) return "Preparing export…";
  if (progress.total !== null) {
    return `Downloaded ${formatBytes(progress.received)} of ${formatBytes(progress.total)}.`;
  }
  return `Downloaded ${formatBytes(progress.received)}.`;
}

function FeedExportStatusBanners({
  sizeWarning,
  exporter,
}: Readonly<{
  sizeWarning: string | null;
  exporter: ReturnType<typeof useFeedExport>;
}>) {
  const exportBusy = exporter.activeKind !== null;
  return (
    <>
      {sizeWarning && (
        <Note severity="warning" title="Export exceeds reimport limits">
          <p>{sizeWarning}</p>
        </Note>
      )}
      {exportBusy && (
        <Note
          title={`Exporting ${exporter.activeKind === "json" ? "JSON" : "list"}…`}
          action={
            <button type="button" className="text-link" onClick={exporter.cancel}>
              Cancel export
            </button>
          }
        >
          <p>{exportProgressMessage(exporter.progress)}</p>
        </Note>
      )}
      {!exportBusy && exporter.statusMessage && <Note>{exporter.statusMessage}</Note>}
      {exporter.errorState && (
        <Note
          severity="warning"
          title="Export failed"
          action={
            <button
              type="button"
              className="text-link"
              onClick={() => {
                const failedKind = exporter.errorState?.kind;
                if (failedKind) void exporter.start(failedKind);
              }}
            >
              Retry export
            </button>
          }
        >
          <p>{exporter.errorState.message}</p>
        </Note>
      )}
    </>
  );
}

function SuricataRecordsNotice({
  effectiveRuleType,
  extractedCount,
  originalCount,
  onSelectType,
}: Readonly<{
  effectiveRuleType: FeedRecordRuleType;
  extractedCount: number;
  originalCount: number;
  onSelectType: (next: "" | "suricata") => void;
}>) {
  if (originalCount === 0) return null;
  if (effectiveRuleType === "suricata") {
    return (
      <Note
        title={`Showing original Suricata signatures (${fmt(originalCount)})`}
        action={
          extractedCount > 0 ? (
            <button type="button" className="text-link" onClick={() => onSelectType("")}>
              View extracted rules ({fmt(extractedCount)})
            </button>
          ) : undefined
        }
      >
        <p>
          Original Suricata signatures are stored separately from extracted DNS and IP entries so signatures are not
          counted twice.
        </p>
      </Note>
    );
  }
  return (
    <Note
      title={`${fmt(originalCount)} original Suricata ${originalCount === 1 ? "signature is" : "signatures are"} stored separately`}
      action={
        <button type="button" className="text-link" onClick={() => onSelectType("suricata")}>
          View original signatures
        </button>
      }
    >
      <p>
        Extracted rules and original signatures are stored independently. Switch to Original Suricata signatures to
        inspect payload-only and full IDS rules.
      </p>
    </Note>
  );
}

function feedRecordTypeOptions(isSuricata: boolean) {
  return [
    { value: "", label: isSuricata ? "All extracted rules" : "All types" },
    { value: "dns", label: RULE_TYPE.dns?.label ?? "DNS" },
    { value: "ip", label: RULE_TYPE.ip?.label ?? "IP" },
    { value: "browser", label: RULE_TYPE.browser?.label ?? "Browser" },
    ...(isSuricata ? [{ value: "suricata", label: "Original Suricata signatures" }] : []),
  ];
}

function defaultFeedRecordRuleType(
  isSuricata: boolean,
  status: FeedStatus | undefined,
  extractedCount: number,
  originalCount: number,
): "" | "suricata" {
  return isSuricata && status && extractedCount === 0 && originalCount > 0 ? "suricata" : "";
}

function FeedRecordsTab({
  active,
  feed,
  status,
  bundles,
  profiles,
  trackedSave,
  onSaved,
  onClearSaved,
  onInspectRun,
  linesDirty,
  setLinesDirty,
  go,
}: Readonly<{
  active: boolean;
  feed: FeedDef & { id: string };
  status: FeedStatus | undefined;
  bundles: readonly BundleDef[];
  profiles: readonly ProfileDef[];
  trackedSave: TrackedManualSave | null;
  onSaved: (saved: TrackedManualSave) => void;
  onClearSaved: () => void;
  onInspectRun: (runId: number) => void;
  linesDirty: boolean;
  setLinesDirty: (dirty: boolean) => void;
  go: Go;
}>) {
  const filesButton = useRef<HTMLButtonElement>(null);
  const [editHandle] = useState(() => Dialog.createHandle());
  // Keep the edit target outside the table so a refresh cannot replace or dismiss the draft.
  const [editingRule, setEditingRule] = useState<ManualRuleTarget | null>(null);
  const editTrigger = useRef<HTMLButtonElement>(null);
  const [importHandle] = useState(() => Dialog.createHandle());
  const [search, setSearch] = useState("");
  const [pickedRuleType, setPickedRuleType] = useState<FeedRecordRuleType | null>(null);
  const [cursorState, setCursorState] = useState<{ key: string; stack: string[] }>({ key: "", stack: [] });
  const [viewMode, setViewMode] = useState<"records" | "lines">("records");

  const isSuricata = feed.format === "suricata";
  const extractedCount = sum(status?.totals);
  const originalCount = status?.original_signatures ?? 0;
  const ruleType = pickedRuleType ?? defaultFeedRecordRuleType(isSuricata, status, extractedCount, originalCount);

  const isLineEditableManual = !feed.provider && feed.format !== "misp-warninglist";
  // Suricata can synthesize several address rules from one signature.
  const canEditRule = isLineEditableManual && !isSuricata;
  const effectiveViewMode = isLineEditableManual ? viewMode : "records";

  const trimmed = search.trim();
  const pageKey = `${feed.id}\0${ruleType}\0${trimmed}`;
  const cursorStack = cursorState.key === pageKey ? cursorState.stack : [];
  const grid = useRef<HTMLDivElement>(null);
  const cursor = cursorStack.at(-1);

  const entriesQuery = useFeedEntries(
    feed.id,
    {
      ...(trimmed ? { q: trimmed } : {}),
      ...(ruleType ? { rule_type: ruleType } : {}),
      ...(cursor ? { cursor } : {}),
      limit: ENTRIES_PAGE_LIMIT,
    },
    active && effectiveViewMode === "records",
  );
  const exportSizeQuery = useFeedExportSize(feed.id, active);
  const exporter = useFeedExport(feed.id);

  const dnsReach = useMemo(() => blockingReachForRuleType(feed, bundles, profiles, "dns"), [feed, bundles, profiles]);
  const ipReach = useMemo(() => blockingReachForRuleType(feed, bundles, profiles, "ip"), [feed, bundles, profiles]);
  const items = entriesQuery.data?.items ?? [];
  const sizeWarning = exportSizeWarning(exportSizeQuery.data);
  const exportBusy = exporter.activeKind !== null;

  function openEditor(raw: string | null, trigger: HTMLButtonElement | null) {
    editTrigger.current = trigger;
    setEditingRule(raw === null ? null : { raw, format: feed.format ?? "adblock" });
    editHandle.open(null);
  }

  function selectRuleType(next: FeedRecordRuleType) {
    setPickedRuleType(next);
    setCursorState({ key: `${feed.id}\0${next}\0${trimmed}`, stack: [] });
  }

  function handleToggleViewMode() {
    if (effectiveViewMode === "lines") {
      if (linesDirty && !confirmDiscardLineEdits()) return;
      setLinesDirty(false);
      setViewMode("records");
    } else {
      setViewMode("lines");
    }
  }

  return (
    <div className="feed-records">
      <div className="record-tools feed-record-tools">
        <ListSearch
          label="Search records (literal or defanged)"
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setCursorState({ key: `${feed.id}\0${ruleType}\0${e.target.value.trim()}`, stack: [] });
          }}
        />
        {effectiveViewMode === "records" ? (
          <>
            <Choice
              small
              label="Record type"
              value={ruleType}
              onChange={(v) => selectRuleType(v as FeedRecordRuleType)}
              options={feedRecordTypeOptions(isSuricata)}
            />
            {entriesQuery.isSuccess && <small>{fmt(items.length)} shown</small>}
          </>
        ) : (
          <button type="button" className="text-link" onClick={handleToggleViewMode}>
            <ArrowLeft size={14} /> Accepted records
          </button>
        )}
        <Pop
          label="Files"
          triggerRef={filesButton}
          buttonClass="action secondary"
          trigger={<><FileIcon /> Files <ChevronDown /></>}
        >
          <div className="record-files">
            {isLineEditableManual && effectiveViewMode === "records" && (
              <Popover.Close className="action secondary" onClick={handleToggleViewMode}>
                <Pencil /> Edit rules &amp; comments
              </Popover.Close>
            )}
            {!feed.provider && (
              <Popover.Close className="action secondary" onClick={() => openEditor(null, filesButton.current)}>
                <FileCode2 /> Edit file
              </Popover.Close>
            )}
            <Popover.Close className="action secondary" onClick={() => importHandle.open(null)}>
              <Upload /> Import
            </Popover.Close>
            <Popover.Close className="action secondary" disabled={exportBusy} onClick={() => void exporter.start("file")}>
              <Download /> {exporter.activeKind === "file" ? "Exporting list…" : "Export list"}
            </Popover.Close>
            <Popover.Close className="action secondary" disabled={exportBusy} onClick={() => void exporter.start("json")}>
              <Download /> {exporter.activeKind === "json" ? "Exporting JSON…" : "Export JSON"}
            </Popover.Close>
          </div>
        </Pop>
      </div>
      {!feed.provider && (
        <ManualFileEditorPanel
          launcher={{ handle: editHandle, returnFocus: editTrigger }}
          rule={editingRule}
          feed={feed}
          status={status}
          onSaved={onSaved}
          go={go}
        />
      )}
      <ImportFeedPanel launcher={{ handle: importHandle, returnFocus: filesButton }} feed={feed} go={go} />

      {!feed.provider && (
        <ManualSaveOutcomeBanner
          feedId={feed.id}
          tracked={trackedSave}
          status={status}
          onClear={onClearSaved}
          onInspectRun={onInspectRun}
        />
      )}
      {!feed.provider && feed.format === "misp-warninglist" && (
        <Note>
          <p>MISP warning lists are stored as JSON. Use <strong>Files → Edit file</strong> to edit the JSON source.</p>
        </Note>
      )}
      <FeedExportStatusBanners sizeWarning={sizeWarning} exporter={exporter} />

      {effectiveViewMode === "lines" ? (
        <>
          <FeedUsesSummary feed={feed} go={go} />
          <ManualLinesEditor
            key={feed.id}
            feed={feed}
            status={status}
            search={search}
            onSaved={onSaved}
            onDirtyChange={setLinesDirty}
          />
        </>
      ) : (
        <>
          {isSuricata && (
            <SuricataRecordsNotice
              effectiveRuleType={ruleType}
              extractedCount={extractedCount}
              originalCount={originalCount}
              onSelectType={selectRuleType}
            />
          )}
          {entriesQuery.error && (
            <Note
              severity="warning"
              title="Could not load records"
              action={
                <button type="button" className="text-link" onClick={() => void entriesQuery.refetch()}>
                  Retry
                </button>
              }
            >
              <p>{errorMessage(entriesQuery.error)}</p>
            </Note>
          )}

          <div className="grid-scroll" ref={grid}>
            <FeedEntryTable
              items={items}
              dnsReach={dnsReach}
              ipReach={ipReach}
              edit={canEditRule ? openEditor : undefined}
            />
            {entriesQuery.isPending && <Loading layout="list">Loading records…</Loading>}
            {!entriesQuery.isPending && !entriesQuery.error && items.length === 0 && (
              <p className="log-empty">No matching records.</p>
            )}
          </div>

          <CursorPagination
            noun="records"
            stack={cursorStack}
            nextCursor={entriesQuery.data?.next_cursor}
            shown={entriesQuery.isSuccess ? items.length : undefined}
            onChange={(stack) => {
              setCursorState({ key: pageKey, stack });
              grid.current?.scrollIntoView({ block: "start" });
            }}
          />
        </>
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
  const [trackedSave, setTrackedSave] = useState<{ feedId: string; save: TrackedManualSave } | null>(null);
  const [linesDirty, setLinesDirty] = useState(false);

  const feed = feedsQuery.data?.find((f): f is FeedDef & { id: string } => f.id === feedId);
  const selectedRunId = selectedRun?.feedId === feedId ? selectedRun.runId : null;
  const activeTrackedSave = trackedSave?.feedId === feedId ? trackedSave.save : null;

  function renderContent() {
    if (feedsQuery.isPending) return <div className="tab-body"><Loading data-settings-loading="true">Loading feed…</Loading></div>;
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
            statusError={statusQuery.error}
            statusPending={statusQuery.isPending}
            onRetryStatus={() => void statusQuery.refetch()}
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
            active={tab === "Records"}
            feed={feed}
            status={statusQuery.data}
            bundles={bundlesQuery.data ?? []}
            profiles={profilesQuery.data ?? []}
            trackedSave={activeTrackedSave}
            onSaved={(save) => setTrackedSave({ feedId: feed.id, save })}
            onClearSaved={() => setTrackedSave(null)}
            linesDirty={linesDirty}
            setLinesDirty={setLinesDirty}
            onInspectRun={(runId) => {
              setSelectedRun({ feedId: feed.id, runId });
              setTab("History");
            }}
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
            linesDirty={linesDirty}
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
