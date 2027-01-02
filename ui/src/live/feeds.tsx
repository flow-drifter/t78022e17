import { useEffect, useMemo, useRef, useState, type ReactNode, type RefObject } from "react";
import { Dialog } from "@base-ui/react/dialog";
import { Popover } from "@base-ui/react/popover";
import {
  Check,
  Download,
  List,
  Plus,
  RefreshCw,
  Upload,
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
  FeedProviderDef,
  FeedStatus,
  FormatInfo,
  MatchKindCounts,
  PendingUpdate,
  ProfileDef,
} from "@/api/types";
import { ruleReach, type RuleReach } from "@/features/bundles/rule";
import { splitEntry, splitRecord } from "@/features/bundles/rule-comment";
import { feedSource, feedState, FEED_STATE, hasHeldOrRejected, importMismatch, isOwnList, sum } from "@/features/feeds/state";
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
import { sourceRows as fileRows } from "@/lib/feed-source-lines";
import { escapeControl } from "@/lib/text";
import {
  Action,
  ActionHint,
  Choice,
  FactList,
  Identity,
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
  type PanelRoute,
} from "@/shared/primitives";
import { fmt, type Go, type LinkProps, type LiveFilters, type SelectTab } from "@/shared/routes";
import { CursorPagination, Pagination } from "@/shared/table";
import { relativeTime, timestamp } from "@/shared/time";
import { useView } from "@/shared/view-state";
import { InspectorShell, useRenameEntity } from "./inspector-shell";
import { Loading, loadingFacts, loadingPanels } from "./loading";
import { feedFormatLabel } from "./download-url";
import {
  acceptOutcomeMessage,
  FeedHistoryTab,
  FeedParserAction,
  FeedParserNote,
  FeedPendingUpdateBanner,
  IncludedFilesNote,
  NothingForDnsNote,
} from "./feed-history";
import { applicableModesForFeed, type FeedModeKey, FeedSettingsTab, MODE_LABELS } from "./feed-settings";
import { FeedUsesSummary } from "./feed-uses";
import { FIELD_HELP } from "./field-help";
import { FailedCheckNote, failedCheckAlert } from "./failed-check";
import { Field } from "./field";
import { asRecord, decisionTone } from "./helpers";
import { ListFilters } from "./filter-menu";
import { ListPage, ListRow } from "./list-page";
import { sortedList, stateValue, timeValue } from "./sorting";
import type { TrackedManualSave } from "./manual-file";
import { PicketRules } from "./picket-rules";
import { isMissingManualFileError } from "./manual-file";
import { ManualFileEditorPanel, ManualSaveOutcomeBanner, RuleAction, type ManualEdit } from "./manual-lines";
import { LiveIgnoreRule } from "./ignore-rule";
import { bundleTakesFeedRuleType, LivePermanentRule, type PermanentRuleType } from "./permanent-rule";
import { useCreateRoute } from "./create-route";
import { useLiveSession } from "./provider";
import {
  PresetInstallOutcomeBanner,
  presetInstallToastMessage,
  type PresetInstallOutcome,
  useFeedPreset,
} from "./provider-presets";
import { PageReadNote, ReadErrorNote } from "./read-note";
import { LiveStartTrial } from "./trials";
import { RecordEntry, RecordTable } from "./record-table";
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

function CreateManualFeedPanel({
  go,
  onInstalled,
}: Readonly<{ go: Go; onInstalled: (outcome: PresetInstallOutcome) => void }>) {
  const { notify } = useLiveSession();
  const saveFeed = useSaveEntity("feeds");
  const [generatedId, setGeneratedId] = useState(generateEntityId);
  const [name, setName] = useState("");
  const [format, setFormat] = useState<FeedFormat>("adblock");
  const [category, setCategory] = useState<Category>("mixed");
  const [domainsAs, setDomainsAs] = useState<"exact" | "subdomains">("exact");
  const [strictHostnames, setStrictHostnames] = useState(false);
  const preset = useFeedPreset("feed", (outcome) => {
    onInstalled(outcome);
    const [feed] = outcome.installed.feeds;
    if (feed) go("feeds", feed);
  });

  async function handleCreate() {
    if (preset.chosen) return preset.install(preset.chosen);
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
      route={useCreateRoute()}
      label="New feed"
      icon={<Plus size={15} />}
      title="New manual feed"
      submit={preset.restores ? "Restore preset" : "Create feed"}
      submitDisabled={!preset.chosen && !name.trim()}
      unsaved={name !== "" || Boolean(preset.chosen)}
      onOpen={() => {
        preset.clear();
        setGeneratedId(generateEntityId());
        setName("");
        setFormat("adblock");
        setCategory("mixed");
        setDomainsAs("exact");
        setStrictHostnames(false);
      }}
      apply={handleCreate}
    >
      {preset.field}
      {!preset.chosen && (
        <>
          <Field label="Name">
            <input value={name} maxLength={100} onChange={(e) => setName(e.target.value)} placeholder="My manual list" />
          </Field>
          <Field label="Format" help={FIELD_HELP.format}>
            <Choice label="Format" value={format} options={FORMAT_OPTIONS} onChange={(v) => setFormat(v as FeedFormat)} />
          </Field>
          {formatOptionKeys(format).includes("domains_as") && (
            <Field label="Domain matching" help={FIELD_HELP.domainsAs}>
              <Choice
                label="Domain matching"
                value={domainsAs}
                options={[
                  { value: "exact", label: DOMAINS_AS.exact?.label ?? "Exact" },
                  { value: "subdomains", label: DOMAINS_AS.subdomains?.label ?? "Subdomains" },
                ]}
                onChange={(v) => setDomainsAs(v as "exact" | "subdomains")}
              />
            </Field>
          )}
          <Toggle
            label="Strict hostnames"
            help="Require valid IDNA2008 hostname literals when parsing entries."
            value={strictHostnames}
            onChange={setStrictHostnames}
          />
          <Field label="Category" help={FIELD_HELP.category}>
            <Choice
              label="Category"
              value={category}
              options={CATEGORY_OPTIONS}
              onChange={(v) => setCategory(v as Category)}
            />
          </Field>
        </>
      )}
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
  // A feed that an earlier release stored as `new` comes back with another id.
  const hasExplicitId = declared?.id !== "new" && (isExport || Boolean(declared?.id?.trim()));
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

function textSource(text: string): ImportSourceValue {
  if (!text) return EMPTY_SOURCE;
  return { file: null, text, info: inspectImport(text.slice(0, HEAD_BYTES), text.length <= HEAD_BYTES) };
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
      <Field label="Format" help={`${FIELD_HELP.format} A Picket export and a MISP file say their own format.`}>
        <Choice
          label="Import format"
          value={format}
          options={FORMAT_OPTIONS}
          onChange={(v) => onFormatChange(v as FeedFormat)}
        />
      </Field>
      {formatOptionKeys(format).includes("domains_as") && (
        <Field label="Domain matching" help={FIELD_HELP.domainsAs}>
          <Choice
            label="Import domain matching"
            value={domainsAs}
            options={[
              { value: "exact", label: DOMAINS_AS.exact?.label ?? "The name itself" },
              { value: "subdomains", label: DOMAINS_AS.subdomains?.label ?? "The name and its subdomains" },
            ]}
            onChange={(v) => onDomainsAsChange(v as "exact" | "subdomains")}
          />
        </Field>
      )}
      <Toggle
        label="Strict hostnames"
        help="Require valid IDNA2008 hostname literals when parsing entries."
        value={strictHostnames}
        onChange={onStrictHostnamesChange}
      />
      {supportedPolicyOptions.includes("redirects") && (
        <Field label="Redirects" help={FIELD_HELP.redirects}>
          <Choice
            label="Import redirects policy"
            value={redirects}
            options={IMPORT_POLICY_CHOICES}
            onChange={(v) => onRedirectsChange(v as PolicyOption)}
          />
        </Field>
      )}
      {supportedPolicyOptions.includes("client_rules") && (
        <Field label="Client-specific rules" help={FIELD_HELP.clientRules}>
          <Choice
            label="Import client-specific rules policy"
            value={clientRules}
            options={IMPORT_POLICY_CHOICES}
            onChange={(v) => onClientRulesChange(v as PolicyOption)}
          />
        </Field>
      )}
      {supportedPolicyOptions.includes("browser_changes") && (
        <Field label="Browser scriptlets and changes" help={FIELD_HELP.browserChanges}>
          <Choice
            label="Import browser changes policy"
            value={browserChanges}
            options={IMPORT_POLICY_CHOICES}
            onChange={(v) => onBrowserChangesChange(v as PolicyOption)}
          />
        </Field>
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

/** The text to import. While a file is chosen it waits, and can be taken instead. */
function PastedContent({
  text,
  unused,
  disabled,
  onUse,
  onChange,
}: Readonly<{ text: string; unused: boolean; disabled: boolean; onUse: () => void; onChange: (text: string) => void }>) {
  if (unused) {
    return (
      <button type="button" className="text-link" disabled={disabled} onClick={onUse}>
        {text ? "Use the pasted text instead" : "Paste text instead"}
      </button>
    );
  }
  return (
    <Field label="Or paste content (list, Picket export, or MISP warninglist JSON)">
      <textarea
        rows={8}
        aria-label="Import content"
        disabled={disabled}
        value={text}
        onChange={(e) => onChange(e.target.value)}
        placeholder="||example.org^"
      />
    </Field>
  );
}

/** A feed without a file yet. */
const isMissing = (error: unknown) => error instanceof ApiError && error.status === 404;

function ImportFeedPanel({
  launcher,
  route,
  feed,
  go,
}: Readonly<{
  launcher?: PanelLauncher;
  route?: PanelRoute;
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
  // The version the person decided on. What is read again in the background may hold somebody's edit, which an import must not replace unasked.
  const [base, setBase] = useState<{ version?: string; problem?: unknown } | null>(null);
  async function readBase() {
    setBase(null);
    const { data, error, isSuccess } = await fileQuery.refetch();
    if (isSuccess) setBase({ version: data.version });
    else setBase(isMissing(error) ? {} : { problem: error ?? new Error("Could not read the current file.") });
  }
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
  // A chosen file goes first. The text stays for when the file is taken back.
  const [pasted, setPasted] = useState("");
  const declared = source.info?.declared;
  // A feed that an earlier release stored as `new` gets another id.
  const declaredName = declared?.name || (declared?.id === "new" ? undefined : declared?.id);
  const [reading, setReading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [fileError, setFileError] = useState("");
  const [textError, setTextError] = useState("");
  const choiceRef = useRef(0);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const maxMib = settingsQuery.data?.settings.feeds?.max_download_mib ?? DEFAULT_DOWNLOAD_MIB;
  const cap = useMemo(() => ({ bytes: maxMib * MIB, fromSettings: Boolean(settingsQuery.data) }), [maxMib, settingsQuery.data]);
  const loadingBaseVersion = isManualExisting && !base;
  const fileReadError = base?.problem !== undefined;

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
  const sourceProblem = source.file ? fileError : textError;
  const { showBareListOptions, showCategoryChoice } = importPanelVisibility(feed, source.info);
  const selectedFormatInfo = formatsQuery.data?.find((f) => f.format === format);
  const supportedPolicyOptions = selectedFormatInfo?.policy_options ?? defaultPolicyOptionsForFormat(format);

  function invalidateSource() {
    choiceRef.current += 1;
    setReading(false);
    setSource(EMPTY_SOURCE);
    setPasted("");
    setFileError("");
    setTextError("");
    if (fileInputRef.current) fileInputRef.current.value = "";
  }

  function takeFileBack() {
    choiceRef.current += 1;
    setReading(false);
    setFileError("");
    setSource(textSource(pasted));
    if (fileInputRef.current) fileInputRef.current.value = "";
  }

  function refuseFile(problem: string) {
    setFileError(problem);
    // So that the same file can be chosen again.
    if (fileInputRef.current) fileInputRef.current.value = "";
  }

  async function handleFileSelect(file: File | undefined) {
    if (!file) {
      takeFileBack();
      return;
    }
    const token = ++choiceRef.current;
    setFileError("");
    // Until the file was read there is nothing to import, and nothing takes its place if that fails.
    setSource({ file, text: "", info: null });
    setReading(true);
    try {
      const info = await inspectFile(file);
      if (choiceRef.current !== token) return;
      const next: ImportSourceValue = { file, text: "", info };
      const sizeProblem = await importSizeProblem(next, cap);
      if (choiceRef.current !== token) return;
      if (sizeProblem) refuseFile(sizeProblem);
      else setSource(next);
    } catch (e) {
      if (choiceRef.current === token) refuseFile(errorMessage(e));
    } finally {
      if (choiceRef.current === token) setReading(false);
    }
  }

  function handleTextChange(text: string) {
    const token = ++choiceRef.current;
    setTextError("");
    setPasted(text);
    const next = textSource(text);
    setSource(next);
    void importSizeProblem(next, cap)
      .then((sizeProblem) => {
        if (choiceRef.current === token && sizeProblem) setTextError(sizeProblem);
      })
      .catch(() => {});
  }

  async function handleImport() {
    if (fileReadError) {
      throw new Error("Retry loading the current file version before importing.");
    }
    if (reading || loadingBaseVersion || sourceProblem || !hasSource(source)) {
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
        baseVersion: base?.version,
      });

      const result = await importFeed.mutateAsync({ id: feed?.id, body, query });
      const leftOut = result.left_out ? `; lines left out: ${fmt(result.left_out)}` : "";
      notify(`Imported into ${feed?.name || name.trim() || declared?.name || result.feed}${leftOut}`);
      if (!feed) go("feeds", result.feed);
    } catch (e) {
      if (isManualExisting && e instanceof ApiError && e.status === 409) void readBase();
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
    !sourceProblem &&
    !previewMismatch &&
    !submitting &&
    !importFeed.isPending;

  return (
    <PanelAction
      launcher={launcher}
      route={route}
      label="Import feed"
      icon={<Upload size={15} />}
      title={feed ? `Import into ${escapeControl(feed.name || feed.id)}` : "Import new feed"}
      submit="Import"
      submitDisabled={!ready}
      unsaved={name !== "" || pasted !== "" || hasSource(source)}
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
          if (isManualExisting) void readBase();
        }
      }}
      apply={handleImport}
    >
      <p>Maximum file size: {fmt(maxMib)} MiB (up to 32× for Picket JSON exports).</p>
      {fileReadError && (
        <ReadErrorNote
          title="Could not check current file version"
          error={base.problem}
          onRetry={() => void readBase()}
        />
      )}
      {!feed && (
        <>
          <Field
            label="Feed name"
            help={declaredName ? `Without one, the feed is called ${escapeControl(declaredName)}, as its export says.` : "Without one, the feed gets the name in its export, or its ID if the file has no name."}
            optional
          >
            <input value={name} maxLength={100} onChange={(e) => setName(e.target.value)} placeholder="Imported list" />
          </Field>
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
            <Field label="Category" help={FIELD_HELP.category}>
              <Choice
                label="Import category"
                value={category}
                options={CATEGORY_OPTIONS}
                onChange={(v) => {
                  setCategory(v as Category);
                  setCategoryTouched(true);
                }}
              />
            </Field>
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
      <Field label="Choose file">
        <input
          ref={fileInputRef}
          type="file"
          aria-label="Import file"
          disabled={submitting}
          onChange={(e) => {
            void handleFileSelect(e.target.files?.[0]);
          }}
        />
      </Field>
      <PastedContent text={pasted} unused={source.file !== null} disabled={submitting} onUse={takeFileBack} onChange={handleTextChange} />
      <ImportModesNote info={source.info} feed={feed} formats={formatsQuery.data} />
      {Boolean(source.info?.declared?.left_out) && (
        <Note severity="warning">
          <p>
            Browser rules left out of this export: {fmt(source.info?.declared?.left_out ?? 0)}. Their lines would also bring
            back a DNS or IP rule that the exported feed doesn&apos;t have.
          </p>
        </Note>
      )}
      {(sourceProblem || previewMismatch) && (
        <Note severity="warning">
          <p>{sourceProblem || previewMismatch}</p>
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

const FEED_SHOW_OPTIONS = [
  { value: "attention", label: "Needs attention" },
  { value: "held", label: "Held / rejected" },
  { value: "unused", label: "Unused" },
  { value: "provider", label: "Provider" },
  { value: "manual", label: "Manual" },
] as const;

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

/** What a filter that needs another read says in place of the list, until that read answers. */
function feedFilterStatus(params: {
  showFilter: FeedShowFilter;
  statusesPending: boolean;
  statusesError: unknown;
  statusesLoaded: boolean;
  bundlesPending: boolean;
  bundlesError: unknown;
  bundlesLoaded: boolean;
}): { loading?: string; empty: string } {
  if ((params.showFilter === "held" || params.showFilter === "attention") && !params.statusesLoaded) {
    if (params.statusesPending) return { loading: "Loading feed statuses…", empty: "" };
    if (params.statusesError) return { empty: "Feed statuses could not be loaded. Retry above to filter by status." };
  }
  if (params.showFilter === "unused" && !params.bundlesLoaded) {
    if (params.bundlesPending) return { loading: "Loading bundle membership…", empty: "" };
    if (params.bundlesError) return { empty: "Bundle membership could not be loaded. Retry above to filter unused feeds." };
  }
  return { empty: "No feeds found." };
}

export function LiveFeedsPage({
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
  const importRoute = useCreateRoute("Import");
  const feedsQuery = useEntities("feeds");
  const bundlesQuery = useEntities("bundles");
  const statusesQuery = useFeedStatuses();
  const { notify } = useLiveSession();
  const [presetOutcome, setPresetOutcome] = useState<PresetInstallOutcome | null>(null);
  const showFilter = asFeedShowFilter(filters?.show);
  const categoryFilter = asFeedCategoryFilter(filters?.category);

  const feeds = feedsQuery.data ?? [];
  const sources = useEntities("feed-providers").data;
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

  const visible =
    statusBlocked || bundlesBlocked
      ? []
      : feeds.filter((f) => {
          const id = f.id ?? "";
          const st = id ? statuses.get(id) : undefined;
          if (showFilter === "provider" && !f.provider) return false;
          if (showFilter === "manual" && !isOwnList(f)) return false;
          if (showFilter === "unused" && usedFeedIds.has(id)) return false;
          if (showFilter === "attention" && !feedNeedsAttention(f, st)) return false;
          if (showFilter === "held" && !hasHeldOrRejected(st)) return false;
          return !categoryFilter || (f.category ?? "mixed") === categoryFilter;
        });

  const filterStatus = feedFilterStatus({
    showFilter,
    statusesPending: statusesQuery.isPending,
    statusesError: statusesQuery.error,
    statusesLoaded,
    bundlesPending: bundlesQuery.isPending,
    bundlesError: bundlesQuery.error,
    bundlesLoaded,
  });

  const statusOf = (f: FeedDef) => statuses.get(f.id ?? "");
  const decidedOf = (f: FeedDef) => statusOf(f)?.hits_24h?.decisive;
  const list = sortedList(
    visible,
    [
      { column: "name", name: "Feed", value: (f) => f.name || f.id },
      {
        column: "status",
        name: "Status",
        className: "col-status",
        value: (f) => {
          const state = feedState(f, statusOf(f), sources);
          return state && stateValue({ tone: stateToneForFeed(state), label: FEED_STATE[state].label });
        },
      },
      { column: "source", name: "Source", className: "col-secondary", value: (f) => feedSource(f, sources) },
      { column: "category", name: "Category", className: "col-secondary", value: (f) => CATEGORY[f.category ?? "mixed"]?.label ?? f.category },
      {
        column: "records",
        name: "Records",
        className: "col-secondary",
        value: (f) => {
          const st = statusOf(f);
          // Equal records go by the signatures shown after them.
          return st && sum(st.totals) + st.original_signatures / 1e9;
        },
        desc: true,
      },
      { column: "decided", name: "Decided · 24h", className: "col-secondary", value: decidedOf, desc: true },
      { column: "updated", name: "Updated", className: "col-time", value: (f) => timeValue(statusOf(f)?.last_change), desc: true },
    ],
    { filters, onRouteChange },
  );

  return (
    <ListPage
      label="Feeds"
      className="feeds"
      actions={
        <>
          <CreateManualFeedPanel
            go={go}
            onInstalled={(outcome) => {
              setPresetOutcome(outcome);
              notify(presetInstallToastMessage(outcome));
            }}
          />
          <ImportFeedPanel route={importRoute} go={go} />
        </>
      }
      tools={
        <ListFilters
          filters={filters}
          onChange={onRouteChange}
          items={[
            { kind: "status", param: "show", value: showFilter, all: "all", options: FEED_SHOW_OPTIONS },
            { kind: "category", param: "category", value: categoryFilter, options: CATEGORY_OPTIONS },
          ]}
        />
      }
      notes={
        <>
          <PageReadNote query={feedsQuery} severity="critical" title="Could not load feeds" />
          {!feedsQuery.error && (
            <PageReadNote
              query={statusesQuery}
              title={statusesLoaded ? "Could not refresh feed statuses — showing last loaded values" : "Could not load feed statuses"}
            />
          )}
          {showFilter === "unused" && !feedsQuery.error && (
            <PageReadNote
              query={bundlesQuery}
              title={bundlesLoaded ? "Could not refresh bundle membership — showing last loaded values" : "Could not load bundle membership"}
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
        isPending: feedsQuery.isPending || (!feedsQuery.error && filterStatus.loading !== undefined),
        error: feedsQuery.error,
      }}
      loading={feedsQuery.isPending ? "Loading feeds…" : (filterStatus.loading ?? "")}
      empty={visible.length === 0 && filterStatus.empty}
      count={`Showing ${fmt(visible.length)} of ${fmt(feeds.length)} ${feeds.length === 1 ? "feed" : "feeds"}`}
    >
      {list.rows.map((f) => {
        const id = f.id ?? "";
        const st = statuses.get(id);
        const state = feedState(f, st, sources);
        const total = st ? sum(st.totals) : null;
        const sigs = st?.original_signatures ?? 0;
        const decided = decidedOf(f);
        const updated = st?.last_change;
        const unread = statusesQuery.isPending ? <Loading layout="text">Loading feed status…</Loading> : "—";
        return (
          <ListRow
            key={id}
            selected={selectedId === id}
            link={rowLink(id)}
            icon={List}
            name={escapeControl(f.name || id)}
          >
            <td>
              <FeedStateLabel state={state} pending={statusesQuery.isPending} />
            </td>
            <td className="col-secondary">{feedSource(f, sources)}</td>
            <td className="col-secondary">{CATEGORY[f.category ?? "mixed"]?.label ?? escapeControl(f.category ?? "mixed")}</td>
            <td className="col-secondary">
              {total !== null ? (
                <>
                  {fmt(total)}
                  {sigs > 0 && <small className="muted"> (+{fmt(sigs)} IDS)</small>}
                </>
              ) : (
                unread
              )}
            </td>
            <td className="col-secondary">{decided === undefined ? unread : fmt(decided)}</td>
            <td>{updated ? relativeTime(updated, undefined, { inline: true }) : unread}</td>
          </ListRow>
        );
      })}
    </ListPage>
  );
}

function FeedStateLabel({ state, pending }: Readonly<{ state: ReturnType<typeof feedState>; pending: boolean }>) {
  if (!state && pending) return <Loading layout="text">Loading feed status…</Loading>;
  return <State tone={stateToneForFeed(state)}>{state ? FEED_STATE[state].label : "—"}</State>;
}

const NO_MATCHES: MatchKindCounts = {
  dns_exact: 0,
  dns_subdomains: 0,
  dns_pattern: 0,
  dns_regex: 0,
  dns_rewrite: 0,
  dns_exception: 0,
  ip_literal: 0,
  ip_range: 0,
  browser_network: 0,
  browser_cosmetic: 0,
  browser_other: 0,
};

function ActiveMatchKindsSection({
  counts: read,
  originalSignatures = 0,
}: Readonly<{
  /** Left out while they load. */
  counts?: MatchKindCounts;
  originalSignatures?: number;
}>) {
  const counts = read ?? NO_MATCHES;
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
      <FactList rows={read ? rows : loadingFacts(rows.map(({ label }) => label))} />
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

const activeTotal = (status: FeedStatus) => sum(status.totals) + status.original_signatures;

function activeEntriesLabel(status: FeedStatus | undefined): string {
  if (!status) return "—";
  const total = fmt(sum(status.totals));
  const sigs = status.original_signatures;
  return sigs > 0 ? `${total} (+${fmt(sigs)} IDS)` : total;
}

/** When a feed was read: from the file saved here, or from its provider. */
function feedSourceRows(feed: FeedDef, status: FeedStatus | undefined): FactRow[] {
  if (feed.picket) return [{ label: "Source", value: "Picket’s own list, updated with Picket" }];
  if (!feed.provider) return [{ label: "Saved file", value: manualSavedFileValue(status) }];
  return [
        ...(feed.file ? [{ label: "Provider file", value: escapeControl(feed.file) }] : []),
        { label: "Last check", value: status?.last_check ? relativeTime(status.last_check) : "—" },
        { label: "Last download", value: status?.last_download ? timestamp(status.last_download) : "—" },
        { label: "Next check", value: status?.next_check ? timestamp(status.next_check) : "—" },
      ];
}

function buildFeedDetailRows(
  feed: FeedDef & { id: string },
  status: FeedStatus | undefined,
  pending: boolean,
): FactRow[] {
  const isManual = !feed.provider;
  if (!status && pending) {
    return [
      { label: "ID", value: escapeControl(feed.id) },
      ...(feed.provider && feed.file ? [{ label: "Provider file", value: escapeControl(feed.file) }] : []),
      ...loadingFacts([
        ...(isManual ? ["Saved file"] : ["Last check", "Last download", "Next check"]),
        "Active entries",
        "Last change",
        "24h decided / also matched",
      ]),
    ];
  }
  return [
    { label: "ID", value: escapeControl(feed.id) },
    ...feedSourceRows(feed, status),
    { label: "Active entries", value: activeEntriesLabel(status) },
    { label: "Last change", value: status?.last_change ? timestamp(status.last_change) : "—" },
    {
      label: "24h decided / also matched",
      value: status?.hits_24h ? `${fmt(status.hits_24h.decisive)} / ${fmt(status.hits_24h.also_matched)}` : "—",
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

function checkProviderDisabledReason(feed: FeedDef, status: FeedStatus | undefined, provider: FeedProviderDef | undefined): ReactNode {
  if (feed.enabled === false) {
    return "Enable this feed in Settings before checking its provider.";
  }
  if (provider?.enabled === false) return "Enable the feed provider before checking it.";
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
    <ActionHint hint="Check this feed’s provider for new files and updates now.">
      <button type="button" className="action secondary" disabled={pending} onClick={onCheck}>
        <RefreshCw size={14} /> {pending ? "Checking…" : "Check provider now"}
      </button>
    </ActionHint>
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
  const providers = useEntities("feed-providers").data;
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
      notify(`Check requested for ${feedSource(feed, providers)}`);
    } catch (e) {
      onActionError(mapWriteError(e).message);
    }
  }

  const checkDisabledReason = checkProviderDisabledReason(feed, status, providers?.find((p) => p.id === feed.provider));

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
            hint="Put the held update into use in place of the current entries."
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
            hint="Keep the current entries and drop the held update. Later checks go on."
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

  const providers = useEntities("feed-providers").data;
  const state = feedState(feed, status, providers);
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
  const detailRows = buildFeedDetailRows(feed, status, statusPending);

  return (
    <>
      <Identity icon={<List size={22} />} title={escapeControl(feed.name || feed.id)}>
        <FeedStateLabel state={state} pending={statusPending} />
        <span>
          · {feedFormatLabel(feed.format)}
          {isManual && ` · ${feedSource(feed, undefined)}`}
        </span>
      </Identity>

      {statusError != null && (
        <ReadErrorNote
          title={status ? "Could not refresh feed status" : "Could not load feed status"}
          error={statusError}
          onRetry={onRetryStatus}
        />
      )}

      {actionError && <Note severity="warning">{actionError}</Note>}

      {state === "failing" && status && (
        <FailedCheckNote
          failed={status.last_check}
          error={status.last_error}
          lastOk={status.last_ok}
          kept={activeTotal(status) > 0 ? "The feed keeps the records it has." : "The feed has no records yet."}
          alert={failedCheckAlert(openAlertsQuery.data, feed.provider, feed.id)}
          go={go}
        />
      )}

      {isManual && status?.manual_retry_at && (
        <Note severity="warning" title="Manual save retry scheduled">
          <p>Core will retry reading the saved file at {timestamp(status.manual_retry_at)}.</p>
        </Note>
      )}

      {pending && (
        <FeedPendingUpdateBanner
          feedId={feed.id}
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
      </Section>

      {status && (
        <ActiveMatchKindsSection counts={status.active_by_kind} originalSignatures={status.original_signatures} />
      )}
      {!status && statusPending && <ActiveMatchKindsSection />}

      <FeedUsesSummary feed={feed} go={go} />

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

/** What a manual feed offers beside one of its rules. */
type EditRule = {
  open: (raw: string, button: HTMLButtonElement) => void;
  feed: FeedDef & { id: string };
  status: FeedStatus | undefined;
  onSaved: (saved: TrackedManualSave) => void;
};

function feedEffectTone(entry: EntryView) {
  if (entry.disabled || entry.ignores != null) return "muted";
  return ["allow", "block", "rewrite"].includes(entry.effect) ? decisionTone(entry.effect) : "muted";
}

/** What an entry does. In a feed of an ignore bundle it ignores rules, or has no effect at all. */
function entryEffect({ effect, ignores }: EntryView) {
  if (ignores == null) return effect;
  return ignores ? "ignore" : "no effect";
}

function FeedEntryDetails({
  entry,
  feed,
  reach,
  edit,
  go,
}: Readonly<{
  entry: EntryView;
  feed: FeedDef & { id: string };
  reach: RuleReach;
  edit?: EditRule;
  go: Go;
}>) {
  const allowName = entry.permanent_allow_eligible ? entry.permanent_allow_name : undefined;
  const rows: FactRow[] = [
    ...(entry.disabled ? [{ label: "Disabled by", value: "Its publisher" }] : []),
    { label: "Type", value: RULE_TYPE[entry.rule_type]?.label ?? escapeControl(entry.rule_type) },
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
    <>
      <FactList rows={rows} />
      {entry.range_exception && (
        <Note severity="warning">
          Exempts no addresses. Write one exception per address, or put the range in an allow bundle.
        </Note>
      )}
      <div className="line-tools">
        {edit && entry.source === "manual" && !entry.dropped_at && !entry.disabled && (
          <>
            <button type="button" className="action secondary" onClick={(event) => edit.open(entry.raw, event.currentTarget)}>
              Edit
            </button>
            <RuleAction change="disable" feed={edit.feed} status={edit.status} raw={entry.raw} onSaved={edit.onSaved} />
            <RuleAction change="remove" feed={edit.feed} status={edit.status} raw={entry.raw} onSaved={edit.onSaved} />
          </>
        )}
        {allowName && <LivePermanentRule action="allow" name={allowName} blockingReach={reach} />}
        {feed.provider && entry.effect === "block" && !entry.disabled && (
          <LiveIgnoreRule compact feed={feed.id} rule={entry.raw} go={go} />
        )}
      </div>
    </>
  );
}

function FeedEntryTable({
  feed,
  items,
  dnsReach,
  ipReach,
  edit,
  go,
}: Readonly<{
  feed: FeedDef & { id: string };
  items: readonly EntryView[];
  dnsReach: RuleReach;
  ipReach: RuleReach;
  edit?: EditRule;
  go: Go;
}>) {
  const [expanded, setExpanded] = useState<string | null>(null);
  return (
    <RecordTable label="Feed records" columns={["Rule", "Effect"]} expandable>
      {items.map((entry) => {
        const key = `${entry.rule_type}:${entry.id}:${entry.key}`;
        const open = expanded === key;
        const effect = entry.disabled ? "disabled" : escapeControl(entryEffect(entry));
        const { rule, comment } = splitEntry(entry);
        return (
          <RecordEntry
            key={key}
            text={escapeControl(rule)}
            detail={comment && escapeControl(comment)}
            status={effect}
            tone={feedEffectTone(entry)}
            open={open}
            onToggle={() => setExpanded(open ? null : key)}
          >
            <FeedEntryDetails
              entry={entry}
              feed={feed}
              reach={entry.rule_type === "ip" ? ipReach : dnsReach}
              edit={edit}
              go={go}
            />
          </RecordEntry>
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

function useFeedExport({ id: feedId, name }: Readonly<{ id: string; name?: string }>) {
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
        `${name || feedId}.${asKind === "json" ? "json" : "txt"}`,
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

type EntryRuleType = "" | "dns" | "ip" | "browser" | "suricata";
/** `disabled`: the rules of a manual feed that are comments in its file, so Core has no records of them. */
type FeedRecordRuleType = EntryRuleType | "disabled";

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

function feedRecordTypeOptions(isSuricata: boolean, canDisable: boolean): { value: FeedRecordRuleType; label: string }[] {
  return [
    { value: "", label: isSuricata ? "All extracted rules" : "All types" },
    { value: "dns", label: RULE_TYPE.dns?.label ?? "DNS" },
    { value: "ip", label: RULE_TYPE.ip?.label ?? "IP" },
    { value: "browser", label: RULE_TYPE.browser?.label ?? "Browser" },
    ...(isSuricata ? [{ value: "suricata" as const, label: "Original Suricata signatures" }] : []),
    ...(canDisable ? [{ value: "disabled" as const, label: "Disabled" }] : []),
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

function FeedTransferMenu({
  triggerRef,
  exporter,
  onImport,
}: Readonly<{
  triggerRef: RefObject<HTMLButtonElement | null>;
  exporter: ReturnType<typeof useFeedExport>;
  onImport: () => void;
}>) {
  const busy = exporter.activeKind !== null;
  return (
    <Pop label="Import / export" triggerRef={triggerRef} buttonClass="text-link" trigger="Import / export">
      <div className="record-files">
        <Popover.Close className="action secondary" onClick={onImport}>
          <Upload /> Import
        </Popover.Close>
        <Popover.Close className="action secondary" disabled={busy} onClick={() => void exporter.start("file")}>
          <Download /> {exporter.activeKind === "file" ? "Exporting list…" : "Export list"}
        </Popover.Close>
        <Popover.Close className="action secondary" disabled={busy} onClick={() => void exporter.start("json")}>
          <Download /> {exporter.activeKind === "json" ? "Exporting JSON…" : "Export JSON"}
        </Popover.Close>
      </div>
    </Pop>
  );
}

function entriesPage(q: string, ruleType: EntryRuleType, cursor: string | undefined) {
  return {
    ...(q ? { q } : {}),
    ...(ruleType ? { rule_type: ruleType } : {}),
    ...(cursor ? { cursor } : {}),
    limit: ENTRIES_PAGE_LIMIT,
  };
}

/** The rules in a manual feed's file that are out of use as comments. */
function DisabledRules({
  feed,
  status,
  search,
  onSaved,
}: Readonly<{
  feed: FeedDef & { id: string };
  status: FeedStatus | undefined;
  search: string;
  onSaved: (saved: TrackedManualSave) => void;
}>) {
  const file = useFeedFile(feed.id);
  const [expanded, setExpanded] = useState<number | null>(null);
  const rules = useMemo(() => {
    if (!file.data) return [];
    const { content, comment_lines, disabled_lines } = file.data;
    const disabled = new Set(disabled_lines);
    const needle = search.toLowerCase();
    return fileRows(content, feed.format ?? "adblock", comment_lines).rows.flatMap(({ text, lineNo = 0 }) =>
      disabled.has(lineNo) && text.toLowerCase().includes(needle)
        ? [{ text, line: lineNo, ...splitRecord(text, feed.format) }]
        : [],
    );
  }, [file.data, feed.format, search]);
  const [page, setPage] = useState(0);
  const start = page < rules.length ? page : 0;
  const missing = isMissingManualFileError(file.error);
  return (
    <>
      {file.error && !missing && (
        <ReadErrorNote title="Could not load records" error={file.error} inCard onRetry={() => void file.refetch()} />
      )}
      <div className="grid-scroll">
        <RecordTable label="Disabled rules" columns={["Rule", "Effect"]} expandable>
          {rules.slice(start, start + ENTRIES_PAGE_LIMIT).map(({ text, line, rule, comment }) => (
            <RecordEntry
              key={line}
              text={escapeControl(rule)}
              detail={comment && escapeControl(comment)}
              status="disabled"
              tone="muted"
              open={expanded === line}
              onToggle={() => setExpanded(expanded === line ? null : line)}
            >
              <FactList rows={[{ label: "Line in the file", value: fmt(line) }]} />
              <div className="line-tools">
                <RuleAction change="enable" feed={feed} status={status} raw={text} line={line} onSaved={onSaved} />
                <RuleAction change="remove" feed={feed} status={status} raw={text} line={line} onSaved={onSaved} />
              </div>
            </RecordEntry>
          ))}
        </RecordTable>
        {file.isPending && <Loading layout="list">Loading records…</Loading>}
        {(file.isSuccess || missing) && rules.length === 0 && (
          <p className="log-empty">{search ? "No matching records." : "No rule of this feed is disabled."}</p>
        )}
      </div>
      <Pagination
        noun="records"
        count={rules.length}
        start={start}
        setPage={setPage}
        pageSize={ENTRIES_PAGE_LIMIT}
      />
    </>
  );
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
  go: Go;
}>) {
  const transferButton = useRef<HTMLButtonElement>(null);
  const [editHandle] = useState(() => Dialog.createHandle());
  // Keep the edit target outside the table so a refresh cannot replace or dismiss the draft.
  const [edit, setEdit] = useState<ManualEdit>({ kind: "file" });
  const editTrigger = useRef<HTMLButtonElement>(null);
  const [importHandle] = useState(() => Dialog.createHandle());
  const [search, setSearch] = useView("find");
  const [pickedRuleType, setPickedRuleType] = useView("kind");
  const [cursorState, setCursorState] = useState<{ key: string; stack: string[] }>({ key: "", stack: [] });

  const isSuricata = feed.format === "suricata";
  const extractedCount = sum(status?.totals);
  const originalCount = status?.original_signatures ?? 0;

  const hasLines = !feed.provider && feed.format !== "misp-warninglist";
  // Suricata can synthesize several address rules from one signature.
  const canEditRule = hasLines && !isSuricata;
  const ruleTypes = feedRecordTypeOptions(isSuricata, canEditRule);
  // "All types" has a name in the address, as it isn't what every list starts with.
  const picked = ruleTypes.find((option) => (option.value || "all") === pickedRuleType);
  const ruleType = picked ? picked.value : defaultFeedRecordRuleType(isSuricata, status, extractedCount, originalCount);

  const trimmed = search.trim();
  const pageKey = `${feed.id}\0${ruleType}\0${trimmed}`;
  const cursorStack = cursorState.key === pageKey ? cursorState.stack : [];
  const grid = useRef<HTMLDivElement>(null);
  const cursor = cursorStack.at(-1);

  const entriesQuery = useFeedEntries(
    feed.id,
    entriesPage(trimmed, ruleType === "disabled" ? "" : ruleType, cursor),
    active && ruleType !== "disabled",
  );
  const exportSizeQuery = useFeedExportSize(feed.id, active);
  const exporter = useFeedExport(feed);

  const dnsReach = useMemo(() => blockingReachForRuleType(feed, bundles, profiles, "dns"), [feed, bundles, profiles]);
  const ipReach = useMemo(() => blockingReachForRuleType(feed, bundles, profiles, "ip"), [feed, bundles, profiles]);
  const items = entriesQuery.data?.items ?? [];
  const sizeWarning = exportSizeWarning(exportSizeQuery.data);

  function openEditor(next: ManualEdit, trigger: HTMLButtonElement) {
    editTrigger.current = trigger;
    setEdit(next);
    editHandle.open(null);
  }

  function selectRuleType(next: FeedRecordRuleType) {
    // What a Suricata list starts with can change with its next update, a choice can't.
    setPickedRuleType(isSuricata ? next || "all" : next);
    setCursorState({ key: `${feed.id}\0${next}\0${trimmed}`, stack: [] });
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
        <Choice
          small
          label="Record type"
          value={ruleType}
          onChange={(v) => selectRuleType(v as FeedRecordRuleType)}
          options={ruleTypes}
        />
        <div className="record-actions">
          {!feed.provider && (
            <button type="button" className="text-link" onClick={(e) => openEditor({ kind: "file" }, e.currentTarget)}>
              Edit as text
            </button>
          )}
          <FeedTransferMenu triggerRef={transferButton} exporter={exporter} onImport={() => importHandle.open(null)} />
          {hasLines && (
            <button type="button" className="action secondary" onClick={(e) => openEditor({ kind: "add" }, e.currentTarget)}>
              <Plus size={15} /> Add
            </button>
          )}
        </div>
      </div>
      {!feed.provider && (
        <ManualFileEditorPanel
          launcher={{ handle: editHandle, returnFocus: editTrigger }}
          edit={edit}
          feed={feed}
          status={status}
          onSaved={onSaved}
        />
      )}
      <ImportFeedPanel launcher={{ handle: importHandle, returnFocus: transferButton }} feed={feed} go={go} />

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
          <p>MISP warning lists are stored as JSON. Use <strong>Edit as text</strong> to change it.</p>
        </Note>
      )}
      <FeedExportStatusBanners sizeWarning={sizeWarning} exporter={exporter} />

      {isSuricata && (
        <SuricataRecordsNotice
          effectiveRuleType={ruleType}
          extractedCount={extractedCount}
          originalCount={originalCount}
          onSelectType={selectRuleType}
        />
      )}
      {ruleType === "disabled" ? (
        <DisabledRules feed={feed} status={status} search={trimmed} onSaved={onSaved} />
      ) : (
        <>
          {entriesQuery.error && (
            <ReadErrorNote
              title="Could not load records"
              error={entriesQuery.error}
              inCard={items.length === 0}
              onRetry={() => void entriesQuery.refetch()}
            />
          )}

          <div className="grid-scroll" ref={grid}>
            <FeedEntryTable
              go={go}
              feed={feed}
              items={items}
              dnsReach={dnsReach}
              ipReach={ipReach}
              edit={
                canEditRule
                  ? {
                      open: (raw, trigger) => openEditor({ kind: "rule", raw, format: feed.format ?? "adblock" }, trigger),
                      feed,
                      status,
                      onSaved,
                    }
                  : undefined
              }
            />
            {entriesQuery.isPending && <Loading layout="list">Loading records…</Loading>}
            {!entriesQuery.isPending && !entriesQuery.error && items.length === 0 && (
              <p className="log-empty">No matching records.</p>
            )}
          </div>

          <CursorPagination
            noun="records"
            always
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
  const saveName = useRenameEntity("feeds", feedId);
  const feedsQuery = useEntities("feeds");
  const bundlesQuery = useEntities("bundles");
  const profilesQuery = useEntities("profiles");
  const statusQuery = useFeedStatus(feedId);
  const [update, setUpdate] = useView("update");
  const [trackedSave, setTrackedSave] = useState<{ feedId: string; save: TrackedManualSave } | null>(null);

  const feed = feedsQuery.data?.find((f): f is FeedDef & { id: string } => f.id === feedId);
  const selectedRunId = /^\d+$/.test(update) ? Number(update) : null;
  const activeTrackedSave = trackedSave?.feedId === feedId ? trackedSave.save : null;

  function renderContent() {
    if (feedsQuery.isPending) return <Panels tab={tab} setTab={setTab} items={loadingPanels(["Overview", "Records", "History", "Settings"], tab, "Loading feed…")} />;
    if (feedsQuery.isError && !feed) {
      return (
        <div className="tab-body">
          <ReadErrorNote
            severity="critical"
            title="Could not load feed"
            error={feedsQuery.error}
            inCard
            onRetry={() => void feedsQuery.refetch()}
          />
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
            onInspectRun={(runId) => setTab("History", { update: String(runId) })}
          />
        ),
      },
      {
        label: "Records",
        content: feed.picket ? (
          <PicketRules feed={feed.id} />
        ) : (
          <FeedRecordsTab
            active={tab === "Records"}
            feed={feed}
            status={statusQuery.data}
            bundles={bundlesQuery.data ?? []}
            profiles={profilesQuery.data ?? []}
            trackedSave={activeTrackedSave}
            onSaved={(save) => setTrackedSave({ feedId: feed.id, save })}
            onClearSaved={() => setTrackedSave(null)}
            onInspectRun={(runId) => setTab("History", { update: String(runId) })}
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
            onSelectRun={(runId) => setUpdate(runId === null ? "" : String(runId))}
          />
        ),
      },
      // Nobody edits Picket's own lists.
      ...(feed.picket
        ? []
        : [
            {
              label: "Settings" as const,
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
          ]),
    ];
    return <Panels items={items} tab={tab} setTab={setTab} />;
  }

  return (
    <InspectorShell
      title={escapeControl(feed?.name || feedId)}
      rename={feed && !feed.picket ? { id: feedId, name: feed.name || feedId, save: saveName } : undefined}
      dismiss={dismiss}
    >
      {renderContent()}
    </InspectorShell>
  );
}
