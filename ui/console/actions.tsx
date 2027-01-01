import { required } from "../src/lib/required";
import { Action, ActionHint, InlineEdit, UnavailableAction, useSteadyList, type ActionProps } from "./primitives";
export { Action, ActionHint, InlineEdit, QuickActions, UnavailableAction } from "./primitives";
import { useFeedPolicy } from "./feed-policy";
import { hasDraft } from "./drafts";
import { creation, demoId, isArea, isPluginLookup, providerAllowedFormats, providerFixedFile, providerListsFiles, type Area } from "./catalog";
import type { Duplicable } from "./layers";
import { DnsAddresses, ProfilePolicy, useProfilePolicy } from "./profile-policy";
import { icons } from "./icons";
import { isComposingKey } from "./keyboard";
import {
  ArrowUp,
  ArrowDown,
  Route,
  Server,
  ArrowLeftRight,
  Upload,
  Download,
  ArrowUpRight,
  Search,
  FileCheck,
  FileX,
  ChevronDown,
  X,
} from "lucide-react";
import { encryptedDns, dotName } from "../src/features/network/edge-dns";
import { feedCategories, usesReference } from "./safety";
import { acceptsMember, formatNames, formatOptions, exampleRule, importedSource, parseList, downloadList } from "./feed-files";
import { slugFromName } from "../src/lib/ids";
import type { BundleDef, BundleFeed, Category, FeedFormat, BundlePurpose } from "../src/api/schema";
import { useContext, useEffect, useId, useState, type ComponentProps, type ReactNode } from "react";
import { Combobox } from "@base-ui/react/combobox";
import { Dialog } from "@base-ui/react/dialog";
import { picketOff, sameIgnore } from "../src/features/bundles/picket";
import { IgnoreBundleField } from "./ignore-setting";
import { COLOURS, NEW_PROFILE_BUNDLES, nextColour, trialChoices, valuesOf, type ProfileColour } from "../src/features/profiles/model";
import { PROFILE_COLOUR, QUERY_LOG } from "../src/lib/terms";
import {
  isDnsLabel,
  feedCount,
  fmt,
  countLabel,
  lowerLabel,
  publishesIds,
  profileBundles,
  type Feed,
  type LinkProps,
  type Profile,
  type Bundle,
} from "./model";
import {
  FactList,
  type FactRow,
  FeedIcon,
  FeedCategory,
  feedSource,
  editMark,
  Choice,
  ClearErrorContext,
  MultiCheck,
  Section,
  SettingsGroup,
  Toggle,
  ProfileLabel,
  InheritedField,
  SettingInput,
  SettingLabel,
  OverrideFilter,
  Note,
} from "./shared";
import type { DetailProps } from "./inventory";
import { FieldError } from "./setting-focus";

// Use the same inspector and footer as nested resource creation. The parent
// stays mounted so cancelling returns to the original row, tab and draft.
export function PanelAction({
  label, hint, title, submit, children, apply, compact, submitDisabled, icon, onOpen, onOpenChange, footerNote,
}: ActionProps & { compact?: boolean; submitDisabled?: boolean; onOpen?: () => void; footerNote?: ReactNode }) {
  const [open, setOpen] = useState(false);
  function setDialogOpen(next: boolean) {
    if (next) onOpen?.();
    onOpenChange?.(next);
    setOpen(next);
  }
  return (
    <Dialog.Root open={open} disablePointerDismissal onOpenChange={setDialogOpen}>
      <ActionHint hint={hint}>
        <Dialog.Trigger className={compact ? "text-link" : "action secondary"}>
          {icon}{label}
        </Dialog.Trigger>
      </ActionHint>
      {open && <Dialog.Portal container={document.querySelector<HTMLElement>(".console") ?? undefined}>
        <Dialog.Popup className="inspector dependency action-panel">
          <div className="panel-head">
            <Dialog.Title render={<strong />}>{title}</Dialog.Title>
            <Dialog.Close className="icon" aria-label="Close details"><X /></Dialog.Close>
          </div>
          <div className="tab-body">
            <InlineEdit dirty unsaved={false} footerNote={footerNote} submit={submit} submitDisabled={submitDisabled}
              cancel={() => setDialogOpen(false)} apply={() => { void apply(); setDialogOpen(false); }}>
              <div className="section">{children}</div>
            </InlineEdit>
          </div>
        </Dialog.Popup>
      </Dialog.Portal>}
    </Dialog.Root>
  );
}

export function useDraftId(saved?: string) {
  const [id] = useState(() => saved ?? demoId());
  return id;
}
type NameProps = {
  name: string;
  saved?: string;
  set: (s: string) => void;
};

export function NameCard({ children, ...props }: NameProps & { children?: ReactNode }) {
  return (
    <div className="section name-card">
      <NameField {...props} />
      {children}
    </div>
  );
}

export function NameField({
  name,
  set,
  label = "Name",
  saved,
}: NameProps & { label?: string }) {
  return (
    <label className="field">
      {label}
      <input
        {...editMark(saved !== undefined && name !== saved)}
        required
        maxLength={100}
        pattern={String.raw`.*\S.*`}
        value={name}
        onChange={(e) => set(e.target.value)}
      />
    </label>
  );
}

function ProfileColours({
  value,
  choose,
  edited,
}: Readonly<{
  edited: boolean;
  value: ProfileColour;
  choose: (c: ProfileColour) => void;
}>) {
  return (
    <div className="field">
      Colour
      <Choice
        label="Colour"
        value={value}
        edited={edited}
        onChange={(id) => choose(id as ProfileColour)}
        options={COLOURS.map((colour) => ({
          value: colour,
          label: (
            <span className={"colour-option " + colour}>
              <i aria-hidden />
              {PROFILE_COLOUR[colour].label}
            </span>
          ),
        }))}
      />
    </div>
  );
}
export function DeleteResource({
  page,
  item,
  reason,
  ctx,
  children,
}: Readonly<{
  page: Area | RecordProps["page"];
  item: { id: string; name: string };
  reason?: ReactNode;
  ctx: DetailProps;
  children?: ReactNode;
}>) {
  const kind = creation[page];
  return (
    <div className="delete-row">
      {reason ? (
        <UnavailableAction reason={reason}>Delete</UnavailableAction>
      ) : (
        <Action
          danger
          label="Delete"
          deletesRecord
          title={"Delete " + item.name + "?"}
          submit={"Delete " + kind}
          apply={() => {
            if (isArea(page)) ctx.demo.deleteEntry(page, item.id);
            else ctx.demo.remove(page, item.id);
            ctx.go.list();
            ctx.changed("Deleted " + item.name);
          }}
        >
          <p>
            This removes the {kind} from the demo. {children}
          </p>
        </Action>
      )}
    </div>
  );
}

export function Duplicate({ page, dirty, link }: Readonly<{ page: Duplicable; dirty: boolean; link: LinkProps }>) {
  const kind = creation[page];
  return (
    <div className="delete-row">
      {dirty ? (
        <button type="button" className="action text-link" disabled title="Apply or cancel changes before duplicating">
          Duplicate {kind}
        </button>
      ) : (
        <a className="action text-link" title={"Copy these settings into a new " + kind} {...link}>
          Duplicate {kind}
        </a>
      )}
    </div>
  );
}

export function NewProfile({ ctx, cancel }: Readonly<{ ctx: DetailProps; cancel: () => void }>) {
  const [draft] = useState<Profile>(() => ({
    ...NEW_PROFILE_BUNDLES,
    ...(ctx.copyFrom && !("purpose" in ctx.copyFrom || "values" in ctx.copyFrom) ? ctx.copyFrom : undefined),
    id: "",
    name: ctx.nameDraft[0],
    colour: nextColour(ctx.data.profiles),
  }));
  return <Membership record={{ page: "profiles", item: draft }} ctx={ctx} cancelNew={cancel} />;
}

const maxListBytes = 4 * 1024 * 1024;

function listInputLabel(provider: boolean, fromFile: boolean, format: FeedFormat) {
  if (provider) return "Picket export";
  if (fromFile) return "List file";
  return format === "misp-warninglist" ? "MISP warning list (JSON)" : "One rule per line";
}

function listInputHelp(provider: boolean, fromFile: boolean, format: FeedFormat) {
  if (provider) return "Only matching Picket exports can be merged. Provider settings stay unchanged.";
  if (fromFile) return "Choose a list in the selected format or a matching Picket export.";
  if (format === "suricata") return "The demo previews simple DNS and IP matches only.";
  if (format === "misp-warninglist") return "Use a JSON list with a type and a list of values. Only reference bundles can use these feeds.";
  return undefined;
}

function ListInputField({
  format,
  provider,
  fromFile,
  setFromFile,
  typed,
  setTyped,
  file,
  fileText,
  error,
  onSelectFile,
  clearFile,
}: Readonly<{
  format: FeedFormat;
  provider: boolean;
  fromFile: boolean;
  setFromFile: (v: boolean) => void;
  typed: string;
  setTyped: (v: string) => void;
  file?: File;
  fileText: string | null;
  error: string;
  onSelectFile: (selected: File) => void;
  clearFile: () => void;
}>) {
  const clearError = useContext(ClearErrorContext);
  const label = listInputLabel(provider, fromFile, format);
  const help = listInputHelp(provider, fromFile, format);
  const placeholder = provider ? "Paste a Picket export" : exampleRule(format);
  return (
    <div className="field">
      <div className="source-heading">
        {label}
        <fieldset className="segments" aria-label="Import source">
          <button
            type="button"
            aria-pressed={!fromFile}
            onClick={() => {
              if (fromFile) {
                clearError?.();
              }
              setFromFile(false);
            }}
          >
            {provider ? "Text" : "Rules"}
          </button>
          <button
            type="button"
            aria-pressed={fromFile}
            onClick={() => {
              if (!fromFile) {
                clearError?.();
              }
              setFromFile(true);
            }}
          >
            File
          </button>
        </fieldset>
      </div>
      {fromFile ? (
        <>
          <div className="feed-file">
            <label className="action secondary">
              <Upload />
              Choose file
              <input
                type="file"
                aria-label="Choose file"
                onChange={(e) => {
                  const selected = e.target.files?.[0];
                  e.target.value = "";
                  if (selected) onSelectFile(selected);
                }}
              />
            </label>
            {file && (
              <>
                <span title={file.name}>{file.name}</span>
                <button type="button" className="text-link" onClick={clearFile}>
                  Remove
                </button>
              </>
            )}
          </div>
          {error && (
            <div role="alert"><Note severity="warning" title="File not loaded">{error}</Note></div>
          )}
          {file && fileText === null && !error && <p>Reading file…</p>}
        </>
      ) : (
        <textarea
          aria-label={label}
          placeholder={placeholder}
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
        />
      )}
      {help && <p>{help}</p>}
    </div>
  );
}

function useListInput(format: FeedFormat, provider: boolean) {
  const [fromFile, setFromFile] = useState(false);
  const [typed, setTyped] = useState("");
  const [fileText, setFileText] = useState<string | null>("");
  const [file, setFile] = useState<File>();
  const [error, setError] = useState("");
  useEffect(() => {
    if (!file || file.size > maxListBytes) return;
    let cancelled = false;
    void file.arrayBuffer().then(
      (bytes) => {
        if (cancelled) return;
        const text = new TextDecoder("utf-8", { ignoreBOM: true }).decode(bytes);
        if (!text.trim()) setError("This file is empty.");
        else setFileText(text);
      },
      () => {
        if (!cancelled) setError("Could not read this file.");
      },
    );
    return () => {
      cancelled = true;
    };
  }, [file, setFileText]);
  function clearFile() {
    setFile(undefined);
    setFileText("");
    setError("");
  }
  function resetInput() {
    clearFile();
    setFromFile(false);
    setTyped("");
  }
  function onSelectFile(selected: File) {
    setFileText(null);
    setError(selected.size > maxListBytes ? "This file is too large for the offline demo. Choose a file up to 4 MiB." : "");
    setFile(selected);
  }
  const input = (
    <ListInputField
      format={format}
      provider={provider}
      fromFile={fromFile}
      setFromFile={setFromFile}
      typed={typed}
      setTyped={setTyped}
      file={file}
      fileText={fileText}
      error={error}
      onSelectFile={onSelectFile}
      clearFile={clearFile}
    />
  );
  return { input, resetInput, rules: fromFile ? fileText : typed, pendingImport: !!file || !!typed.trim() };
}

function exportFormatButtonLabel(format?: FeedFormat) {
  if (format === "suricata") return "Rules file";
  if (format === "misp-warninglist") return "MISP list";
  return "List file";
}

function ExportRules({ feed, ctx }: Readonly<{ feed: Feed; ctx: DetailProps }>) {
  const available = ctx.data.rules.filter((r) => r.feed === feed.id).map((r) => r.text);
  const total = feed.idsRules ?? feedCount(feed);
  const partial = !!feed.provider && available.length < total;
  if (!available.length && !feed.source?.trim()) {
    return <p>{total ? "The demo only counts this feed’s records. There are no rules to export." : "This feed has no rules to export."}</p>;
  }
  return (
    <>
      <p>
        {partial
          ? `Sample only. The demo includes ${available.length} of ${total.toLocaleString()} active records.`
          : "Download " + countLabel(available.length, "rule") + " from " + feed.name + "."}
      </p>
      {feed.source !== undefined && <p>The original format keeps comments and spacing. JSON includes rules only.</p>}
      <div className="feed-file">
        <button type="button" className="action secondary" onClick={() => downloadList(feed, available, false, partial)}>
          <Download />
          {exportFormatButtonLabel(feed.format)}
        </button>
        <button type="button" className="action secondary" disabled={!available.length} onClick={() => downloadList(feed, available, true, partial)}>
          <Download />
          JSON
        </button>
      </div>
    </>
  );
}

function feedSaveMessage(params: {
  settingsDirty: boolean;
  feed?: Feed;
  name: string;
  added: number;
  replace: boolean;
  pendingImport: boolean;
}) {
  const { settingsDirty, feed, name, added, replace, pendingImport } = params;
  if (settingsDirty) return feed ? "Changes saved" : "Created " + name.trim();
  if (added) return "Imported " + countLabel(added, "rule");
  if (replace && pendingImport) return "Imported comments only. No active rules.";
  return "No new rules";
}

function feedSubmitLabel(feed: Feed | undefined, importing: boolean, settingsDirty: boolean, replace: boolean) {
  if (!feed) return "Create feed";
  if (!importing || settingsDirty) return "Apply Changes";
  return replace ? "Replace rules" : "Merge rules";
}

function validateFeedSaveInput(params: {
  feed?: Feed;
  repository: boolean;
  path: string;
  resolved?: FeedFormat;
  allowedFormats?: readonly string[];
  pendingImport: boolean;
  importing: boolean;
  rules: string | null;
  openImport: () => void;
}) {
  const { feed, repository, path, resolved, allowedFormats, pendingImport, importing, rules, openImport } = params;
  if (!feed && repository && !path) throw new Error("Enter a repository file.");
  if (!resolved) throw new Error("Choose the file format.");
  if (!feed && allowedFormats && !allowedFormats.includes(resolved)) {
    throw new Error("Choose a format supported by this provider.");
  }
  if (feed && pendingImport && !importing) {
    openImport();
    throw new Error("Review the pending import before applying changes.");
  }
  if (pendingImport && hasDraft()) throw new Error("Apply or cancel your changes in Records before importing.");
  if (rules === null) throw new Error("Wait for a valid file or remove it.");
  if (pendingImport && !rules.trim()) throw new Error("The selected input is empty. Switch back to review your draft.");
}

function NewFeedImportSection({
  ctx,
  provider,
  repository,
  file,
  path,
  detected,
  resolved,
  allowedFormats,
  formatFields,
  onSelectProvider,
  onChangeFile,
  onSelectFormat,
}: Readonly<{
  ctx: DetailProps;
  provider: string;
  repository: boolean;
  file: string;
  path: string;
  detected?: FeedFormat;
  resolved?: FeedFormat;
  allowedFormats?: readonly string[];
  formatFields: ReactNode;
  onSelectProvider: (v: string) => void;
  onChangeFile: (v: string) => void;
  onSelectFormat: (v: FeedFormat) => void;
}>) {
  const choices = allowedFormats ? formatOptions.filter((o) => allowedFormats.includes(o.value)) : formatOptions;
  return (
    <Section title="Import settings" icon={Download}>
      <div className="field">
        Source
        <Choice
          label="Source"
          value={provider}
          onChange={onSelectProvider}
          options={[{ value: "", label: "Manual" }, ...ctx.data.providers.map((p) => ({ value: p.id, label: p.name }))]}
        />
      </div>
      {repository && <NameField label="Repository file" name={file} set={onChangeFile} />}
      {detected ? (
        <div className="meta-row"><span>Detected format</span><span>{formatNames[detected]}</span></div>
      ) : path && (
        <div className="field">
          Format
          <Choice label="Format" value={resolved ?? ""} inherited="Choose format…"
            onChange={(v) => onSelectFormat(v as FeedFormat)} options={choices} />
          {provider && <small>Couldn’t determine the format from this file.</small>}
        </div>
      )}
      {resolved && formatFields}
      {provider && <p>Provider updates use example data. The preview makes no downloads.</p>}
    </Section>
  );
}

function FeedTransferSection({
  feed,
  ctx,
  provider,
  transfer,
  show,
  importing,
  pendingImport,
  replace,
  setReplace,
  input,
}: Readonly<{
  feed: Feed;
  ctx: DetailProps;
  provider: string;
  transfer?: "Import" | "Export";
  show: (next?: "Import" | "Export") => void;
  importing: boolean;
  pendingImport: boolean;
  replace: boolean;
  setReplace: (v: boolean) => void;
  input: ReactNode;
}>) {
  return (
    <Section title="Import and export" icon={ArrowLeftRight} action={<small>{feed.idsRules == null ? fmt(feedCount(feed)) + " active" : countLabel(feed.idsRules, "signature")}</small>}>
      <div className="feed-file">
        {(["Import", "Export"] as const).map((action) => (
          <button
            type="button"
            className="action secondary"
            key={action}
            aria-expanded={transfer === action}
            onClick={() => show(action === transfer ? undefined : action)}
          >
            {action === "Import" ? <Upload /> : <Download />}
            {action}
          </button>
        ))}
      </div>
      {(importing || pendingImport) && (
        <div hidden={!importing}>
          {!provider && (
            <div className="field">
              Mode
              <Choice
                label="Mode"
                value={replace ? "replace" : "merge"}
                onChange={(v) => setReplace(v === "replace")}
                options={[
                  { value: "merge", label: "Merge" },
                  { value: "replace", label: "Replace" },
                ]}
              />
            </div>
          )}
          {replace && <Note severity="warning">This replaces all active records in {feed.name}.</Note>}
          {input}
        </div>
      )}
      {transfer === "Export" && <ExportRules feed={feed} ctx={ctx} />}
    </Section>
  );
}

export function FeedSettings({ feed, ctx, cancelNew }: Readonly<{ feed?: Feed; ctx: DetailProps; cancelNew?: () => void }>) {
  const [name, set] = ctx.nameDraft;
  const id = useDraftId(feed?.id);
  const [enabled, setEnabled] = useState(feed?.enabled !== false);
  const [category, setCategory] = useState<Category>(feed?.category ?? "mixed");
  const [choice, setChoice] = useState<FeedFormat>();
  const [provider, setProvider] = useState(feed?.provider ?? "");
  const [file, setFile] = useState(feed?.file ?? "");
  const source = ctx.data.providers.find((p) => p.id === provider);
  const repository = !!source && providerListsFiles(source.values);
  const fixedFile = source ? providerFixedFile(source.values) : "response";
  const allowedFormats = source ? providerAllowedFormats(source.values) : undefined;
  const path = repository ? file.trim() : fixedFile;
  const detected = source && ctx.demo.detectedFormat(source, path);
  const resolved = feed?.format ?? detected ?? choice ?? (!provider ? "adblock" : undefined);
  const format = resolved ?? "adblock";
  const { input, resetInput, rules, pendingImport } = useListInput(format, !!provider);
  const [transfer, setTransfer] = useState<"Import" | "Export">();
  const [replace, setReplace] = useState(false);
  const handling = useFeedPolicy(feed && ctx.demo.feedSettings(id), format, !!provider);
  const settingsDirty = !feed || handling.dirty || name !== feed.name || enabled !== (feed.enabled !== false) || category !== feed.category;
  const importing = transfer === "Import";
  function discardInput() {
    if (pendingImport && !window.confirm("Discard the imported rules?")) return false;
    resetInput();
    return true;
  }
  function resetTransfer() {
    resetInput();
    setTransfer(undefined);
    setReplace(false);
  }
  function save() {
    validateFeedSaveInput({ feed, repository, path, resolved, allowedFormats, pendingImport, importing, rules, openImport: () => setTransfer("Import") });
    const ruleText = rules ?? "";
    const changes = { name: name.trim(), enabled, category, ...handling.changes() };
    const replaceImport = replace || (!feed && !provider);
    const target = feed
      ? { ...feed, format, format_options: changes.format_options }
      : { format, format_options: changes.format_options };
    const lines = ruleText.trim() ? parseList(ruleText, format, target, replaceImport) : [];
    const savedId = feed || !provider ? id : ctx.demo.newFeedId(provider, path);
    if (feed) {
      if (settingsDirty) ctx.demo.editFeed(id, changes);
    } else {
      ctx.demo.createFeed({
        ...changes,
        id: savedId,
        provider: provider || null,
        file: provider ? path : null,
        format,
      });
    }
    const added = pendingImport ? ctx.demo.importRules(savedId, lines, replaceImport, importedSource(ruleText, format)) : 0;
    resetTransfer();
    set(name.trim());
    ctx.changed(feedSaveMessage({ settingsDirty, feed, name, added, replace, pendingImport }));
    if (!feed) ctx.go("feeds", savedId);
  }
  const hasNewUnsaved = !!(handling.dirty || name || provider || file || pendingImport || !enabled || category !== "mixed" || format !== "adblock");
  return (
    <InlineEdit
      place={ctx.tab}
      unsaved={feed ? undefined : hasNewUnsaved}
      dirty={settingsDirty || pendingImport}
      apply={save}
      submit={feedSubmitLabel(feed, importing, settingsDirty, replace)}
      cancel={
        cancelNew ??
        (() => {
          if (!feed) return;
          handling.reset();
          set(feed.name);
          setEnabled(feed.enabled !== false);
          setCategory(feed.category ?? "mixed");
          resetTransfer();
        })
      }
    >
      <NameCard saved={feed?.name} name={name} set={set}>
        <div className="field">
          Category
          <Choice
            label="Category"
            value={category}
            onChange={(v) => setCategory(v as Category)}
            edited={!!feed && category !== feed.category}
            options={feedCategories.map((c) => ({ value: c, label: <FeedCategory category={c} /> }))}
          />
        </div>
        <Toggle label="Enabled" edited={!!feed && enabled !== (feed.enabled !== false)} value={enabled} onChange={setEnabled} />
        {feed && handling.formatFields}
      </NameCard>
      {!feed && (
        <NewFeedImportSection
          ctx={ctx}
          provider={provider}
          repository={repository}
          file={file}
          path={path}
          detected={detected}
          resolved={resolved}
          allowedFormats={allowedFormats}
          formatFields={handling.formatFields}
          onSelectProvider={(v) => {
            if (v === provider || !discardInput()) return;
            setProvider(v);
            setChoice(undefined);
            setFile("");
          }}
          onChangeFile={(v) => { setFile(v); setChoice(undefined); }}
          onSelectFormat={setChoice}
        />
      )}
      {resolved && handling.fields}
      {feed && (
        <FeedTransferSection
          feed={feed}
          ctx={ctx}
          provider={provider}
          transfer={transfer}
          show={setTransfer}
          importing={importing}
          pendingImport={pendingImport}
          replace={replace}
          setReplace={setReplace}
          input={input}
        />
      )}
      {!feed && !provider && (
        <Section title="Import a list" icon={Upload}>
          {input}
        </Section>
      )}
    </InlineEdit>
  );
}

export function NewBundle({ ctx, cancel }: Readonly<{ ctx: DetailProps; cancel: () => void }>) {
  const id = useDraftId();
  const copy = ctx.copyFrom && "purpose" in ctx.copyFrom ? ctx.copyFrom : undefined;
  const item = {
    id,
    name: copy ? copy.name + " copy" : "",
    purpose: copy?.purpose ?? "block",
    feeds: copy?.feeds,
    hot_max_mib: copy?.hot_max_mib,
    ignore: copy?.ignore,
  };
  return <Membership ctx={ctx} cancelNew={cancel} record={{ page: "bundles", item }} />;
}
export function OrderButtons<T>({
  name,
  index,
  items,
  move,
}: {
  name: string;
  index: number;
  items: T[];
  move: (items: T[], target: number) => void;
}) {
  return [-1, 1].map((step) => {
    const Icon = step < 0 ? ArrowUp : ArrowDown;
    const target = index + step;
    return (
      <button
        key={step}
        className="icon"
        type="button"
        aria-label={"Move " + name + (step < 0 ? " up" : " down")}
        disabled={target < 0 || target >= items.length}
        onClick={() => {
          const next = [...items];
          const moved = next.splice(index, 1);
          next.splice(target, 0, ...moved);
          move(next, target);
        }}
      >
        <Icon />
      </button>
    );
  });
}

/** Runs a save. The overrides filter can leave out the very field that it is refused for, so that clears it. */
export function showRefused(ctx: Pick<DetailProps, "overridesOnly" | "toggleOverrides">, save: () => void) {
  try {
    save();
  } catch (error) {
    if (error instanceof FieldError && ctx.overridesOnly) ctx.toggleOverrides();
    throw error;
  }
}

/** The records that keep one from being deleted: each by name, or their number and where they are listed. */
export function listedAt(names: readonly string[], where: string) {
  return names.length > 3 ? `${fmt(names.length)} records. ${where} lists them.` : names.join(", ") + ".";
}

function membershipDisplayLimit(
  showAll: boolean | undefined,
  chosen: { id: string; name: string; icon?: ReactNode }[],
) {
  if (showAll) return chosen.length;
  if (chosen.some((o) => !!o.icon || o.name.length > 13) && chosen.length > 2) return 1;
  return 3;
}

function MembershipSelectionChips({
  ordered,
  summary,
  title,
  chosen,
  expanded,
  limit,
  openRecord,
  onToggleExpand,
}: Readonly<{
  ordered?: boolean;
  summary?: string;
  title: string;
  chosen: { id: string; name: string; label?: ReactNode; icon?: ReactNode }[];
  expanded: boolean;
  limit: number;
  openRecord?: (id: string) => LinkProps;
  onToggleExpand: () => void;
}>) {
  if (ordered && chosen.length > 1) return `${chosen.length} providers`;
  if (summary !== undefined) return summary;
  const shown = expanded ? chosen : chosen.slice(0, limit);
  return (
    <>
      {" "}
      {!chosen.length && <span className="muted">Select {lowerLabel(title)}</span>}
      {shown.map((o) => (
        <span className="choice-tag" key={o.id} title={o.name}>
          {o.icon}
          <span className="tag-text">{o.label ?? o.name}</span>
          {openRecord && (
            <a aria-label={"Open " + o.name} title={"Open " + o.name} {...openRecord(o.id)}>
              <ArrowUpRight size={14} />
            </a>
          )}
        </span>
      ))}
      {chosen.length > limit && (
        <button type="button" className="show-tags" aria-expanded={expanded} onClick={onToggleExpand}>
          {expanded ? "Show fewer" : `+${chosen.length - limit} more`}
        </button>
      )}
    </>
  );
}

function handleSingleMatchEnter(
  e: Parameters<NonNullable<ComponentProps<typeof Combobox.Input>["onKeyDown"]>>[0],
  filtered: string[],
  selected: string[],
  select: (ids: string[]) => void,
) {
  if (isComposingKey(e.nativeEvent)) {
    e.preventBaseUIHandler();
    return;
  }
  if (e.key !== "Enter") return;
  if (e.currentTarget.getAttribute("aria-activedescendant")) return;
  e.preventDefault();
  e.preventBaseUIHandler();
  if (filtered.length === 1 && filtered[0]) {
    const only = filtered[0];
    select(selected.includes(only) ? selected.filter((v) => v !== only) : [...selected, only]);
  }
}

export function MembershipChoices({
  title,
  options,
  selected,
  select,
  openRecord,
  ordered,
  showAll,
  summary,
  edited,
}: Readonly<{
  edited?: boolean;
  summary?: string;
  ordered?: boolean;
  showAll?: boolean;
  openRecord?: (id: string) => LinkProps;
  title: string;
  options: { id: string; name: string; label?: ReactNode; icon?: ReactNode; meta?: string }[];
  selected: string[];
  select: (ids: string[]) => void;
}>) {
  const [expanded, setExpanded] = useState(false);
  const steady = useSteadyList();
  const byId = new Map(options.map((o) => [o.id, o]));
  const lowerTitle = lowerLabel(title);
  const searchLabel = "Search " + lowerTitle;
  // Put existing selections first when opening, then keep the rows still while picking.
  const [snapshot, setSnapshot] = useState<Set<string>>();
  const pinned = snapshot ?? new Set(selected);
  const [search, setSearch] = useState("");
  const items = options.map((o) => o.id).sort((a, b) => Number(pinned.has(b)) - Number(pinned.has(a)));
  const matches = (id: string, query: string) => {
    const o = byId.get(id);
    return [o?.name, id, o?.meta].join(" ").toLowerCase().includes(query.trim().toLowerCase());
  };
  const filtered = search.trim() ? items.filter((id) => matches(id, search)) : items;
  const chosen = selected.flatMap((id) => byId.get(id) ?? []);
  // Keep space for an identifiable name when labels are long or include icons.
  const limit = membershipDisplayLimit(showAll, chosen);
  return (
    <>
      <Combobox.Root
        multiple
        modal={false}
        autoHighlight
        items={items}
        value={selected}
        onValueChange={select}
        onOpenChange={(open, details) => {
          steady.onOpenChange(open, details.event);
          setSnapshot(open ? new Set(selected) : undefined);
          if (!open) setSearch("");
        }}
        inputValue={search}
        onInputValueChange={(value, details) => {
          if (!details.isItemPress) setSearch(value);
        }}
        itemToStringLabel={(id) => byId.get(id)?.name ?? id}
        filter={matches}
      >
        <div className="choice multi-choice" data-label={title}>
          <span className={showAll || expanded || chosen.length <= limit ? "chips" : "chips collapsed"}>
            <MembershipSelectionChips
              ordered={ordered}
              summary={summary}
              title={title}
              chosen={chosen}
              expanded={expanded}
              limit={limit}
              openRecord={openRecord}
              onToggleExpand={() => setExpanded(!expanded)}
            />{" "}
          </span>
          <Combobox.Trigger ref={steady.trigger} {...editMark(edited)} className="multi-trigger" aria-label={title}>
            <Combobox.Icon>
              <ChevronDown size={14} />
            </Combobox.Icon>
          </Combobox.Trigger>
        </div>
        <Combobox.Portal>
          <Combobox.Positioner className="floating" anchor={steady.anchor} sideOffset={6} align="start" collisionPadding={8}>
            <Combobox.Popup ref={steady.popup} className="popup choices multi-options">
              <label className="source-search">
                <Search />
                <Combobox.Input
                  type="search"
                  aria-label={searchLabel}
                  placeholder={searchLabel}
                  onKeyDown={(e) => handleSingleMatchEnter(e, filtered, selected, select)}
                />
              </label>
              <Combobox.Empty>No matching {lowerTitle}</Combobox.Empty>
              <Combobox.List aria-label={title}>
                {(id: string) => {
                  const o = byId.get(id);
                  if (!o) return null;
                  return (
                    <Combobox.Item className="option" key={id} value={id} aria-label={o.name}>
                      <MultiCheck />
                      <span className={o.icon ? "feed-label" : undefined}>
                        {o.icon}
                        {o.label ?? o.name}
                      </span>
                      {o.meta && <small>{o.meta}</small>}
                    </Combobox.Item>
                  );
                }}
              </Combobox.List>
            </Combobox.Popup>
          </Combobox.Positioner>
        </Combobox.Portal>
      </Combobox.Root>
      {ordered &&
        chosen.length > 1 &&
        chosen.map(({ id, name }, index) => (
          <div key={id} className="provider-order">
            <span>
              {index + 1}. {name}
            </span>
            <OrderButtons name={name} index={index} items={selected} move={select} />
          </div>
        ))}
    </>
  );
}

type RecordProps = { page: "profiles"; item: Profile } | { page: "bundles"; item: Bundle } | { page: "feeds"; item: Feed };
const changedList = (a: string[], b: string[]) => a.length !== b.length || a.some((v, i) => v !== b[i]);

function ruleTypesForFormat(format?: FeedFormat) {
  if (format === "hosts") return ["dns"];
  if (format === "adblock") return ["dns", "ip", "browser"];
  return ["dns", "ip"];
}

function suricataBundleNote(purpose: BundlePurpose, idsMode?: Feed["idsMode"]) {
  if (!publishesIds(purpose)) return "Only extracted DNS and IP rules are available for this bundle.";
  if (idsMode === "drop") return "This feed ignores original Suricata (IDS) signatures.";
  return "Suricata (IDS) rules are published in a separate file.";
}

function ProfileIdentityFields({
  dnsName,
  savedDns,
  renaming,
  dns,
  colour,
  originalColour,
  cancelNew,
  setDns,
  choose,
}: Readonly<{
  dnsName: string;
  savedDns: string;
  renaming: boolean;
  dns: ReturnType<typeof encryptedDns>;
  colour: ProfileColour;
  originalColour: ProfileColour;
  cancelNew?: () => void;
  setDns: (v: string) => void;
  choose: (c: ProfileColour) => void;
}>) {
  return (
    <>
      <label className="field">
        <span>DNS name</span>
        <input
          {...editMark(renaming)}
          required
          maxLength={63}
          placeholder="e.g. guests-office"
          value={dnsName}
          onChange={(e) => setDns(e.target.value)}
        />
      </label>
      {renaming && (
        <Note title="Update clients that use this DNS name">
          <p>
            Once gateways apply the change, they’ll refuse requests using the old DoH path or DoT name. Ordinary DNS and
            UniFi assignments stay the same.
          </p>
          {isDnsLabel(dnsName) && (
            <>
              <p>
                DoH path
                <br />
                <code>
                  /dns-query/{savedDns} → /dns-query/{dnsName}
                </code>
              </p>
              <p>
                DoT server
                <br />
                <code>
                  {dns ? dotName(dns, savedDns) : savedDns} → {dns ? dotName(dns, dnsName) : dnsName}
                </code>
              </p>
            </>
          )}
        </Note>
      )}
      <ProfileColours edited={!cancelNew && colour !== originalColour} value={colour} choose={choose} />
    </>
  );
}

function sourceMeta(feed: Feed, picket: readonly string[]) {
  if (picket.includes(feed.id)) return "Picket default";
  return feed.enabled === false ? "Disabled" : feedSource(feed);
}

function BundleMembersSection({
  ctx,
  picket,
  purpose,
  edgeBundle,
  bundlesChanged,
  dirty,
  cancelNew,
  selected,
  select,
  capId,
  cap,
  initialCap,
  setCap,
  ignore,
  savedIgnore,
  setIgnore,
  current,
  setSource,
  sourceFeed,
  updateSource,
}: Readonly<{
  ctx: DetailProps;
  /** Picket's defaults, on or off. */
  picket: readonly string[];
  purpose: BundlePurpose;
  edgeBundle: boolean;
  bundlesChanged: boolean;
  dirty: boolean;
  cancelNew?: () => void;
  selected: string[];
  select: (ids: string[]) => void;
  capId: string;
  cap: string;
  initialCap: string;
  setCap: (v: string) => void;
  ignore: BundleDef["ignore"];
  savedIgnore: BundleDef["ignore"];
  setIgnore: (v: BundleDef["ignore"]) => void;
  current?: BundleFeed;
  setSource: (v: string) => void;
  sourceFeed?: Feed;
  updateSource: (patch: Partial<BundleFeed>) => void;
}>) {
  const { data } = ctx;
  const format = sourceFeed?.format;
  const types = ruleTypesForFormat(format);
  return (
    <>
      <Section title="Source feeds" icon={icons.feeds}>
        <MembershipChoices
          title="Source feeds"
          edited={bundlesChanged}
          options={data.feeds
            .filter((f) => acceptsMember(purpose, f))
            .map((o) => ({
              id: o.id,
              name: o.name,
              icon: <FeedIcon feed={o} />,
              meta: sourceMeta(o, picket),
            }))}
          selected={selected}
          select={select}
          openRecord={dirty ? undefined : (id) => ctx.go.link("feeds", id)}
        />
        {purpose === "allow" && (
          <p>Manual allows are intentional exceptions. Only provider feeds raise alerts when they override a block.</p>
        )}
        {purpose === "reference" && (
          <p>These lists flag potential mistakes in block feeds. They never allow a domain on their own.</p>
        )}
        {purpose === "ignore" && (
          <p>Block bundles leave rules for what these lists name out of the feeds that come from a provider.</p>
        )}
        {purpose === "ids" && <p>Each feed’s rule handling determines which Suricata signatures are published.</p>}
      </Section>
      {purpose === "block" && (
        <div className="section">
          <IgnoreBundleField value={ignore} bundles={data.bundles} edited={!cancelNew && !sameIgnore(ignore, savedIgnore)} onChange={setIgnore} />
        </div>
      )}
      {purpose !== "ids" && purpose !== "ignore" && (edgeBundle || current) && (
        <SettingsGroup title="Advanced" icon={icons.settings}>
          {edgeBundle && (
            <div className="field">
              <SettingLabel label="Memory cap (MiB)" htmlFor={capId}
                help="Limit the memory this bundle can use on each gateway. Leave blank to apply only the gateway’s overall bundle budget." />
              <SettingInput id={capId} aria-label="Memory cap (MiB)"
                type="number"
                min="1"
                placeholder="No cap"
                value={cap}
                {...editMark(!cancelNew && cap !== initialCap)}
                onChange={(e) => setCap(e.target.value)}
              />
            </div>
          )}
          {current && (
            <>
              <div className="field">
                Source feed
                <Choice
                  label="Source feed"
                  value={current.feed}
                  options={selected.map((id) => {
                    const f = required(data.feeds.find((f) => f.id === id), "source feed");
                    return {
                      value: id,
                      label: (
                        <span className="row">
                          <FeedIcon feed={f} />
                          {f.name}
                        </span>
                      ),
                    };
                  })}
                  onChange={setSource}
                />
              </div>
              <div className="field">
                <SettingLabel label="Rule types" help="Choose which kinds of rules from this feed go into the bundle. Other bundles using the same feed keep their own selection." />
                <MembershipChoices
                  title="Rule types"
                  showAll
                  options={types.map((id, i) => ({ id, name: ["DNS", "IP", "Browser"][i] ?? id }))}
                  selected={current.rule_types?.filter((type) => types.includes(type)) ?? types}
                  select={(ids) =>
                    updateSource({ rule_types: ids.length === types.length ? null : (ids as BundleFeed["rule_types"]) })
                  }
                />
                {format === "suricata" && <small>{suricataBundleNote(purpose, sourceFeed?.idsMode)}</small>}
              </div>
              {purpose === "block" && (
                <div className="field">
                  <SettingLabel label="Storage" help="Memory avoids disk reads. Disk uses less memory. Automatic keeps frequently matched entries in memory within the bundle’s cap." />
                  <Choice
                    label="Storage"
                    value={current.tier ?? "hot"}
                    options={[
                      { value: "hot", label: "Memory" },
                      { value: "cold", label: "Disk" },
                      { value: "auto", label: "Automatic" },
                    ]}
                    onChange={(v) => updateSource({ tier: v as BundleFeed["tier"] })}
                  />
                </div>
              )}
            </>
          )}
        </SettingsGroup>
      )}
    </>
  );
}

function ProfileDnsSection({
  ctx,
  view,
  filtered,
  cancelNew,
  upstream,
  originalUpstream,
  setUpstream,
  log,
  originalLog,
  inheritedLog,
  setLog,
}: Readonly<{
  ctx: DetailProps;
  view: ReturnType<DetailProps["demo"]["profileView"]>;
  filtered: boolean;
  cancelNew?: () => void;
  upstream: string;
  originalUpstream: string;
  setUpstream: (v: string) => void;
  log: string;
  originalLog: string;
  inheritedLog: string;
  setLog: (v: string) => void;
}>) {
  if (filtered && !log && log === originalLog && !upstream && !originalUpstream) return null;
  const inherited = view.inherited.upstream_group;
  const inheritedUpstream = ctx.data.groups.find((g) => g.id === inherited)?.name ?? inherited ?? "Not set";
  return (
    <Section title="DNS settings" icon={Server}>
      {(!filtered || upstream || originalUpstream) && (
        <InheritedField
          label="Upstream group"
          help="The DNS servers that answer the names this profile lets through."
          baseline={inheritedUpstream}
          reset={upstream ? () => setUpstream("") : undefined}
        >
          <Choice
            label="Upstream group"
            inherited={inheritedUpstream}
            create={{ page: "groups", open: ctx.createDependency }}
            value={upstream}
            options={ctx.data.groups.map((g) => ({ value: g.id, label: g.name }))}
            onChange={setUpstream}
            edited={!cancelNew && upstream !== originalUpstream}
          />
        </InheritedField>
      )}
      <InheritedField
        label="Query log"
        help="Choose which future requests appear in Queries. Active trials always record matches. Existing records stay until their retention period ends."
        source={view.source("query_log")}
        baseline={inheritedLog}
        reset={log ? () => setLog("") : undefined}
      >
        <Choice
          label="Query log"
          value={log}
          inherited={inheritedLog}
          edited={!cancelNew && log !== originalLog}
          onChange={setLog}
          options={Object.entries(QUERY_LOG).map(([key, entry]) => ({ value: key, label: entry.label }))}
        />
      </InheritedField>
    </Section>
  );
}

function ProfileRoutingSection({
  ctx,
  profile,
  filtered,
  routingChanged,
  cancelNew,
  zones,
  setZones,
  before,
  setBefore,
  after,
  setAfter,
  savedBefore,
  savedAfter,
}: Readonly<{
  ctx: DetailProps;
  profile: Profile;
  filtered: boolean;
  routingChanged: boolean;
  cancelNew?: () => void;
  zones: string[];
  setZones: (ids: string[]) => void;
  before: string[];
  setBefore: (ids: string[]) => void;
  after: string[];
  setAfter: (ids: string[]) => void;
  savedBefore: string[];
  savedAfter: string[];
}>) {
  if (filtered && !routingChanged) return null;
  const { data } = ctx;
  return (
    <SettingsGroup title="Routing and lookups" icon={Route} open={filtered}>
      {data.zones.length > 0 && (
        <div className="field">
          <SettingLabel label="Forward zones" help="Send names under these domains to their own upstream groups. Other names use the profile’s usual group." />
          <MembershipChoices
            title="Forward zones"
            options={data.zones}
            selected={zones}
            select={setZones}
            edited={!cancelNew && changedList(zones, profile.forward_zones ?? [])}
          />
        </div>
      )}
      <div className="field">
        <SettingLabel label="Before answering" help="The gateway waits for a verdict within its time limit. A block verdict can stop the request before the device receives an answer." />
        <MembershipChoices
          ordered
          title="Before answering"
          options={data.lookups.filter((l) => !after.includes(l.id) && !isPluginLookup(l.values))}
          selected={before}
          select={setBefore}
          edited={!cancelNew && changedList(before, savedBefore)}
        />
        {data.lookups.some((l) => isPluginLookup(l.values)) && (
          <small>Providers that use a plugin aren’t listed here. Plugins run beside Core and not on the gateway.</small>
        )}
      </div>
      <div className="field">
        <SettingLabel label="After answering" help="Core checks the name after the device receives its answer. A match can raise an alert, but the reply has already been sent." />
        <MembershipChoices
          ordered
          title="After answering"
          options={data.lookups.filter((l) => !before.includes(l.id))}
          selected={after}
          select={setAfter}
          edited={!cancelNew && changedList(after, savedAfter)}
        />
      </div>
    </SettingsGroup>
  );
}

function ProfileBundlesSection({
  ctx,
  profile,
  filtered,
  bundlesChanged,
  dirty,
  cancelNew,
  initial,
  selected,
  select,
  allowed,
  setAllowed,
  trials,
  setTrials,
  eligible,
  log,
  inherited,
}: Readonly<{
  ctx: DetailProps;
  profile: Profile;
  filtered: boolean;
  bundlesChanged: boolean;
  dirty: boolean;
  cancelNew?: () => void;
  initial: string[];
  selected: string[];
  select: (ids: string[]) => void;
  allowed: string[];
  setAllowed: (ids: string[]) => void;
  trials: string[];
  setTrials: (ids: string[]) => void;
  eligible: (string | undefined)[];
  log: string;
  inherited?: string;
}>) {
  if (filtered && !bundlesChanged) return null;
  function bundleField(
    title: string,
    saved: string[],
    filter: (b: Bundle) => boolean,
    value: string[],
    setValue: (next: string[]) => void,
    help: string,
  ) {
    return (
      <div className="field">
        <SettingLabel label={title} help={help} />
        <MembershipChoices
          title={title}
          edited={!cancelNew && changedList(saved, value)}
          options={ctx.data.bundles
            .filter(filter)
            .map((b) => ({ id: b.id, name: b.name, meta: countLabel(b.feeds?.length ?? 0, "feed") }))}
          selected={value}
          select={setValue}
          openRecord={dirty || cancelNew ? undefined : (id) => ctx.go.link("bundles", id)}
        />
      </div>
    );
  }
  return (
    <Section title="Filtering bundles" icon={icons.bundles}>
      {bundleField("Allow bundles", profile.allow ?? [], (b) => b.purpose === "allow", allowed, setAllowed,
        "An allow rule takes priority when the same name also matches a block bundle. Answer checks can still block a returned address.")}
      {bundleField("Block bundles", initial, (b) => b.purpose === "block" && !trials.includes(b.id), selected, select,
        "Matching requests are blocked using this profile’s block response. Use a trial first to see which queries would be affected.")}
      {bundleField(
        "Trial bundles",
        profile.trial_bundles ?? [],
        (b) => eligible.includes(b.id) || trials.includes(b.id),
        trials,
        setTrials,
        "Record what these bundles would block without changing DNS replies. Trial matches follow short-term retention.",
      )}
      {trials.some((id) => !profile.trial_bundles?.includes(id)) && (log || inherited) !== "all" && (
        <p>Trial matches are recorded even when ordinary allowed queries aren&apos;t logged.</p>
      )}
    </Section>
  );
}

type MembershipBundle = Pick<Bundle, "id" | "name" | "purpose" | "feeds" | "hot_max_mib" | "ignore" | "picket" | "picket_off">;

function computeMembershipState(params: {
  profile?: Profile;
  bundle?: MembershipBundle;
  name: string;
  original: string;
  purpose: BundlePurpose;
  cap: string;
  initialCap: string;
  options: Record<string, BundleFeed>;
  upstream: string;
  originalUpstream: string;
  zones: string[];
  before: string[];
  after: string[];
  savedBefore: string[];
  savedAfter: string[];
  colour: ProfileColour;
  originalColour: ProfileColour;
  log: string;
  originalLog: string;
  typedDns?: string;
  savedDns: string;
  initial: string[];
  selected: string[];
  allowed: string[];
  trials: string[];
  rulesDirty: boolean;
  overridesCount: number;
  cancelNew?: () => void;
  hasCopyFrom: boolean;
  overridesOnly: boolean;
}) {
  const {
    profile, bundle, name, original, purpose, cap, initialCap, options, upstream, originalUpstream, zones,
    before, after, savedBefore, savedAfter, colour, originalColour, log, originalLog,
    typedDns, savedDns, initial, selected, allowed, trials, rulesDirty, overridesCount,
    cancelNew, hasCopyFrom, overridesOnly,
  } = params;
  const dnsName = typedDns ?? (cancelNew ? slugFromName(name, 63) : savedDns);
  const renaming = !!profile && !cancelNew && dnsName !== savedDns;
  const typedNew = !!cancelNew && !!profile && typedDns !== undefined && typedDns !== slugFromName(name, 63);
  const identityChanged = renaming || typedNew || colour !== originalColour || name !== original;
  const bundlesChanged =
    changedList(initial, selected) ||
    changedList(profile?.allow ?? [], allowed) ||
    changedList(profile?.trial_bundles ?? [], trials);
  const routingChanged =
    upstream !== originalUpstream ||
    changedList(zones, profile?.forward_zones ?? []) ||
    changedList(before, savedBefore) ||
    changedList(after, savedAfter);
  const dirty =
    purpose !== (bundle?.purpose ?? "block") ||
    typedNew ||
    !!Object.keys(options).length ||
    rulesDirty ||
    routingChanged ||
    cap !== initialCap ||
    identityChanged ||
    bundlesChanged ||
    log !== originalLog;
  const showOverrides = !!profile && (!cancelNew || hasCopyFrom);
  return {
    dnsName,
    renaming,
    identityChanged,
    bundlesChanged,
    routingChanged,
    dirty,
    showOverrides,
    filtered: showOverrides && overridesOnly,
    overrideCount: overridesCount + (log ? 1 : 0) + (upstream ? 1 : 0),
  };
}

function eligibleTrialIds(
  profile: Profile | undefined,
  selected: string[],
  attachments: NonNullable<Profile["lookup_providers"]>,
  data: DetailProps["data"],
) {
  if (!profile) return [];
  return trialChoices(
    { block: selected, trial_bundles: [], lookup_providers: valuesOf({ ...profile, lookup_providers: attachments }).lookup_providers },
    data.bundles,
    data.lookupProviders,
  ).filter((c) => !c.blocked).map((c) => c.bundle.id);
}

function MembershipIdentityCard({
  filtered,
  identityChanged,
  cancelNew,
  original,
  name,
  set,
  profile,
  bundle,
  dnsName,
  savedDns,
  renaming,
  dns,
  colour,
  originalColour,
  setDns,
  choose,
  purpose,
  setPurpose,
  select,
  setCap,
  setOptions,
  edgeBundle,
  usedByCount,
}: Readonly<{
  filtered: boolean;
  identityChanged: boolean;
  cancelNew?: () => void;
  original: string;
  name: string;
  set: (v: string) => void;
  profile?: Profile;
  bundle?: MembershipBundle;
  dnsName: string;
  savedDns: string;
  renaming: boolean;
  dns: ReturnType<typeof encryptedDns>;
  colour: ProfileColour;
  originalColour: ProfileColour;
  setDns: (v: string) => void;
  choose: (c: ProfileColour) => void;
  purpose: BundlePurpose;
  setPurpose: (p: BundlePurpose) => void;
  select: (ids: string[]) => void;
  setCap: (v: string) => void;
  setOptions: (opts: Record<string, BundleFeed>) => void;
  edgeBundle: boolean;
  usedByCount: number;
}>) {
  if (filtered && !identityChanged) return null;
  const usedByText = usedByCount === 1 ? "one profile" : `${usedByCount} profiles`;
  return (
    <NameCard saved={cancelNew ? undefined : original} name={name} set={set}>
      {profile && (
        <ProfileIdentityFields
          dnsName={dnsName}
          savedDns={savedDns}
          renaming={renaming}
          dns={dns}
          colour={colour}
          originalColour={originalColour}
          cancelNew={cancelNew}
          setDns={setDns}
          choose={choose}
        />
      )}
      {bundle && cancelNew && (
        <div className="field">
          Purpose
          <Choice
            label="Purpose"
            value={purpose}
            onChange={(v) => {
              if (v === purpose) return;
              setPurpose(v as BundlePurpose);
              select([]);
              setCap("");
              setOptions({});
            }}
            options={[
              { value: "block", label: "Block" },
              { value: "allow", label: "Allow" },
              { value: "reference", label: "Reference" },
              { value: "lookup_scope", label: "Lookup scope" },
              { value: "ids", label: "IDS" },
              { value: "ignore", label: "Ignore" },
            ]}
          />
        </div>
      )}
      {bundle && !cancelNew && edgeBundle && usedByCount > 0 && <p>Changes affect {usedByText} using this bundle.</p>}
    </NameCard>
  );
}

function Membership({
  record,
  ctx,
  cancelNew,
}: Readonly<{
  record:
    | { page: "profiles"; item: Profile }
    | { page: "bundles"; item: MembershipBundle };
  ctx: DetailProps;
  cancelNew?: () => void;
}>) {
  const { data, demo, changed } = ctx;
  const { item: { id, name: original } } = record;
  const profile = record.page === "profiles" ? record.item : undefined;
  const bundle = record.page === "bundles" ? record.item : undefined;
  const [purpose, setPurpose] = useState<BundlePurpose>(bundle?.purpose ?? "block");
  const initialCap = String(bundle?.hot_max_mib ?? "");
  const capId = useId();
  const [cap, setCap] = useState(initialCap);
  const [ignore, setIgnore] = useState(bundle?.ignore);
  const [source, setSource] = useState("");
  const [options, setOptions] = useState<Record<string, BundleFeed>>({});
  const [zones, setZones] = useState(profile?.forward_zones ?? []);
  const providers = (timing: string) =>
    (profile?.lookup_providers ?? []).filter((l) => l.timing === timing).flatMap((l) => l.provider ?? []);
  const savedBefore = providers("before_answer");
  const savedAfter = providers("after_answer");
  const [before, setBefore] = useState(savedBefore);
  const [after, setAfter] = useState(savedAfter);
  const attachments = [...before, ...after].map((provider) => ({
    ...profile?.lookup_providers?.find((l) => l.provider === provider),
    provider,
    timing: before.includes(provider) ? ("before_answer" as const) : ("after_answer" as const),
  }));
  const originalColour = profile?.colour ?? COLOURS[0];
  const [colour, setColour] = useState(originalColour);
  const view = profile ? demo.profileView(ctx.copyFrom?.id ?? id) : undefined;
  const rules = useProfilePolicy(profile, view?.stored, view?.inherited);
  const dns = encryptedDns(data.settings.settings);
  const originalUpstream = view?.stored.upstream_group ?? "";
  const [upstream, setUpstream] = useState(originalUpstream);
  const originalLog = view?.stored.query_log ?? "";
  const [log, setLog] = useState<string>(originalLog);
  const inherited = view?.inherited.query_log;
  const inheritedLog = (inherited && QUERY_LOG[inherited]?.label) || "Not set";
  const [name, set] = ctx.nameDraft;
  const savedDns = profile?.dns_name ?? id;
  const [typedDns, setTypedDns] = useState<string>();
  const initial = profile?.block ?? bundle?.feeds?.map((f) => f.feed) ?? [];
  const [selected, setSelected] = useState(initial);
  const members = selected.map((feed) => options[feed] ?? bundle?.feeds?.find((m) => m.feed === feed) ?? { feed });
  const current = members.find((m) => m.feed === source) ?? members[0];
  const edgeBundle = purpose === "block" || purpose === "allow";
  const sourceFeed = current && data.feeds.find((f) => f.id === current.feed);
  function updateSource(patch: Partial<BundleFeed>) {
    if (current?.feed) setOptions({ ...options, [current.feed]: { ...current, ...patch } });
  }
  const [allowed, setAllowed] = useState(profile?.allow ?? []);
  const [trials, setTrials] = useState(profile?.trial_bundles ?? []);
  const eligible = eligibleTrialIds(profile, selected, attachments, data);
  const usedBy = bundle ? data.profiles.filter((p) => profileBundles(p).includes(id)) : [];
  const state = computeMembershipState({
    profile, bundle, name, original, purpose, cap, initialCap, options, upstream, originalUpstream, zones,
    before, after, savedBefore, savedAfter, colour, originalColour, log, originalLog,
    typedDns, savedDns, initial, selected, allowed, trials,
    rulesDirty: rules.dirty, overridesCount: rules.v.$overrides.length,
    cancelNew, hasCopyFrom: !!ctx.copyFrom, overridesOnly: ctx.overridesOnly,
  });
  const { dnsName, renaming, identityChanged, bundlesChanged, routingChanged, showOverrides, filtered, overrideCount } = state;
  const dirty = state.dirty || !sameIgnore(ignore, bundle?.ignore);
  function saveProfile() {
    if (trials.some((t) => !eligible.includes(t))) {
      throw new Error("A trial bundle is in use by a before-answer lookup. Change the trial or provider scope first.");
    }
    const changes = {
      ...rules.changes(),
      name: name.trim(),
      colour,
      dns_name: dnsName,
      upstream_group: upstream || undefined,
      forward_zones: zones,
      lookup_providers: attachments,
      allow: allowed,
      block: selected,
      trial_bundles: trials,
      query_log: log ? (log as Profile["query_log"]) : undefined,
    };
    if (cancelNew) {
      const createdId = demo.createProfile(changes);
      changed("Created " + changes.name);
      ctx.go("profiles", createdId);
      return true;
    }
    demo.editProfile(id, changes);
    rules.discard();
    return false;
  }
  function saveBundle() {
    const limit = cap ? Number(cap) : null;
    const extra = { hot_max_mib: limit, ...(purpose === "block" ? { ignore } : {}), feeds: members, picket_off: picketOff(bundle ?? {}, members) };
    if (members.some((m) => m.rule_types?.length === 0)) throw new Error("Choose at least one rule type for each source feed.");
    if (cancelNew) {
      demo.createBundle({ id, name: name.trim(), purpose, ...extra });
      changed("Created " + name.trim());
      ctx.go("bundles", id);
      return true;
    }
    demo.editBundle(id, name.trim(), extra);
    setOptions({});
    setCap(String(limit ?? ""));
    return false;
  }
  function save() {
    if (profile && saveProfile()) return;
    if (bundle && saveBundle()) return;
    set(name.trim());
    changed("Changes saved");
  }
  const title = profile ? "Profile" : "Bundle";
  return (
    <InlineEdit
      dirty={!!cancelNew || dirty}
      unsaved={dirty}
      submit={cancelNew ? "Create " + title.toLowerCase() : "Apply Changes"}
      apply={() => showRefused(ctx, save)}
      cancel={
        cancelNew ??
        (() => {
          set(original);
          setTypedDns(undefined);
          setUpstream(originalUpstream);
          setZones(profile?.forward_zones ?? []);
          setCap(initialCap);
          setIgnore(bundle?.ignore);
          setOptions({});
          setBefore(savedBefore);
          setAfter(savedAfter);
          setColour(originalColour);
          setLog(originalLog);
          rules.discard();
          setSelected(initial);
          setAllowed(profile?.allow ?? []);
          setTrials(profile?.trial_bundles ?? []);
        })
      }
    >
      {showOverrides && <OverrideFilter title="Profile settings" count={overrideCount} pending={rules.dirty || log !== originalLog || upstream !== originalUpstream} ctx={ctx} />}
      <MembershipIdentityCard
        filtered={filtered}
        identityChanged={identityChanged}
        cancelNew={cancelNew}
        original={original}
        name={name}
        set={set}
        profile={profile}
        bundle={bundle}
        dnsName={dnsName}
        savedDns={savedDns}
        renaming={renaming}
        dns={dns}
        colour={colour}
        originalColour={originalColour}
        setDns={setTypedDns}
        choose={setColour}
        purpose={purpose}
        setPurpose={setPurpose}
        select={setSelected}
        setCap={setCap}
        setOptions={setOptions}
        edgeBundle={edgeBundle}
        usedByCount={usedBy.length}
      />
      {profile ? (
        <ProfileBundlesSection
          ctx={ctx}
          profile={profile}
          filtered={filtered}
          bundlesChanged={bundlesChanged}
          dirty={dirty}
          cancelNew={cancelNew}
          initial={initial}
          selected={selected}
          select={setSelected}
          allowed={allowed}
          setAllowed={setAllowed}
          trials={trials}
          setTrials={setTrials}
          eligible={eligible}
          log={log}
          inherited={inherited}
        />
      ) : (
        <BundleMembersSection
          ctx={ctx}
          picket={[...(bundle?.picket ?? []), ...(bundle?.picket_off ?? [])]}
          purpose={purpose}
          edgeBundle={edgeBundle}
          bundlesChanged={bundlesChanged}
          dirty={dirty}
          cancelNew={cancelNew}
          selected={selected}
          select={setSelected}
          capId={capId}
          cap={cap}
          initialCap={initialCap}
          setCap={setCap}
          ignore={ignore}
          savedIgnore={bundle?.ignore}
          setIgnore={setIgnore}
          current={current}
          setSource={setSource}
          sourceFeed={sourceFeed}
          updateSource={updateSource}
        />
      )}
      {profile && view && (
        <ProfileDnsSection
          ctx={ctx}
          view={view}
          filtered={filtered}
          cancelNew={cancelNew}
          upstream={upstream}
          originalUpstream={originalUpstream}
          setUpstream={setUpstream}
          log={log}
          originalLog={originalLog}
          inheritedLog={inheritedLog}
          setLog={setLog}
        />
      )}
      {profile && <ProfilePolicy policy={rules} data={data} filtered={filtered} />}
      {profile && (
        <ProfileRoutingSection
          ctx={ctx}
          profile={profile}
          filtered={filtered}
          routingChanged={routingChanged}
          cancelNew={cancelNew}
          zones={zones}
          setZones={setZones}
          before={before}
          setBefore={setBefore}
          after={after}
          setAfter={setAfter}
          savedBefore={savedBefore}
          savedAfter={savedAfter}
        />
      )}
      {profile && !cancelNew && !filtered && <DnsAddresses data={data} name={savedDns} />}
      {!cancelNew && !filtered && <Duplicate page={record.page} dirty={dirty} link={ctx.duplicate(id)} />}
    </InlineEdit>
  );
}

function recordDependencies(record: RecordProps, data: DetailProps["data"]) {
  const { page, item } = record;
  if (page === "profiles") return data.networks.filter((n) => n.bindings.some((b) => b.profile === item.id));
  if (page === "bundles") return data.profiles.filter((p) => profileBundles(p).includes(item.id));
  return data.bundles.filter((b) => b.feeds?.some((f) => f.feed === item.id));
}

function deleteBlockedReason(record: RecordProps, ctx: DetailProps): ReactNode {
  const { page, item } = record;
  const { demo, data } = ctx;
  if (item.system) return "System " + page + " cannot be deleted.";
  if (page === "bundles" && usesReference(data.safety, item.id)) {
    return "Remove this reference bundle from Settings → Safety checks first.";
  }
  const providers = page === "bundles" ? demo.lookupUsers(item.id) : [];
  if (providers.length) {
    return "Remove this bundle from its lookup scopes first. It is used by " + listedAt(providers.map((p) => p.name), "Overview");
  }
  const dependencies = recordDependencies(record, data);
  if (!dependencies.length) return "";
  if (page === "bundles") {
    if (dependencies.length > 3) return `Remove this bundle from its ${fmt(dependencies.length)} profiles before deleting it. Overview lists them.`;
    return (
      <>
        Remove this bundle from {dependencies.length === 1 ? "profile" : "profiles"}{" "}
        {dependencies.map((v) => (
          <ProfileLabel key={v.id} data={data} id={v.id} />
        ))}{" "}
        before deleting.
      </>
    );
  }
  const [kind, tab] = page === "profiles" ? ["network", "Assignments"] : ["bundle", "Overview"];
  if (dependencies.length > 3) {
    return `Remove this ${creation[page]} from its ${fmt(dependencies.length)} ${kind}s before deleting it. ${tab} lists them.`;
  }
  return `Remove this ${creation[page]} from the ${kind}${dependencies.length === 1 ? "" : "s"} ${dependencies.map((v) => v.name).join(", ")} before deleting it.`;
}

function deleteExtraNote(record: RecordProps) {
  if (record.page === "feeds" && record.item.provider) return "Its file will be excluded from future provider updates.";
  if (record.page === "profiles") return "Device group and tag assignments for this profile will also be removed.";
  return "";
}

export function Manage({ record, ctx }: Readonly<{ record: RecordProps; ctx: DetailProps }>) {
  const { page, item } = record;
  const reason = deleteBlockedReason(record, ctx);
  return (
    <>
      {page === "feeds" ? <FeedSettings feed={item} ctx={ctx} /> : <Membership record={record} ctx={ctx} />}
      {!(page === "profiles" && ctx.overridesOnly) && (
        <DeleteResource page={page} item={item} reason={reason} ctx={ctx}>
          {deleteExtraNote(record)}
        </DeleteResource>
      )}
    </>
  );
}

/** What a held update would change, in the figures of its alert. */
export function heldFacts(feed: Feed): FactRow[] {
  return (feed.status.pending_update?.changes ?? []).flatMap(({ rule_type, previous, added, removed }) => {
    const rules = rule_type.toUpperCase() + " rules";
    return [
      { key: rule_type, label: rules + " now", value: fmt(previous) },
      { key: rule_type + "+", label: "Added", value: <span className="green">+{fmt(added)}</span> },
      { key: rule_type + "-", label: "Removed", value: <span className="red">−{fmt(removed)}</span> },
      { key: rule_type + "=", label: rules + " after", value: fmt(previous + added - removed) },
    ];
  });
}

export function HeldActions({ feed, ctx }: Readonly<{ feed: Feed; ctx: DetailProps }>) {
  const { demo, changed } = ctx;
  return (
    <>
      <Action
        icon={<FileCheck />}
        label="Accept update"
        hint="Replace the active records with the held update, rebuild affected bundles and resolve the alert."
        title={"Apply the held update to " + feed.name + "?"}
        submit="Apply update"
        apply={() => {
          demo.decideUpdate(feed, "accept");
          changed("Update accepted · Alert resolved");
        }}
      >
        <FactList rows={heldFacts(feed)} />
        <p>The proposed records replace the active list. Picket rebuilds affected bundles and resolves the hold.</p>
      </Action>
      <Action
        label="Discard"
        hint="Keep the current records and resolve the hold. Future feed checks will continue."
        icon={<FileX />}
        danger
        title="Discard held update?"
        submit="Discard update"
        apply={() => {
          demo.decideUpdate(feed, "discard");
          changed("Update discarded · Alert resolved");
        }}
      >
        <p>Keep the current records in {feed.name} and resolve the hold. Future checks continue.</p>
      </Action>
    </>
  );
}
