import { required } from "../demo/required";
import { useFeedPolicy } from "./feed-policy";
import { hasDraft } from "./drafts";
import { creation, demoId, isArea, type Area } from "./catalog";
import type { Duplicable } from "./layers";
import { DnsAddresses, ProfilePolicy, useProfilePolicy } from "./profile-policy";
import { icons } from "./icons";
import { ArrowUp, ArrowDown, Route, Server, ArrowLeftRight } from "lucide-react";
import { encryptedDns, dotName } from "../src/features/network/edge-dns";
import { feedCategories, usesReference } from "./safety";
import { acceptsFeed, formatNames, formatOptions, exampleRule, importedSource, parseList, downloadList } from "./feed-files";
import { slugFromName } from "../src/lib/ids";
import type { BundleFeed, Category, FeedFormat, BundlePurpose } from "../src/api/schema";
import { useEffect, useId, useState, type ReactNode } from "react";
import { Combobox } from "@base-ui/react/combobox";
import { ActionHint } from "./hint";
import { Dialog } from "@base-ui/react/dialog";
import { COLOURS, nextColour, trialChoices, valuesOf, type ProfileColour } from "../src/features/profiles/model";
import { PROFILE_COLOUR, QUERY_LOG } from "../src/lib/terms";
import { Upload, Download, ArrowUpRight, Search, FileCheck, FileX, ChevronDown, X } from "lucide-react";
import {
  isDnsLabel,
  feedCount,
  fmt,
  countLabel,
  publishesIds,
  profileBundles,
  type Feed,
  type LinkProps,
  type Profile,
  type Bundle,
} from "./model";
import {
  FeedIcon,
  FeedCategory,
  feedSource,
  editMark,
  Choice,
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

export function QuickActions({ children }: { children: ReactNode }) {
  return (
    <section className="quick-actions">
      <h3>Quick actions</h3>
      <div>{children}</div>
    </section>
  );
}

export function UnavailableAction({ reason, children }: { reason: ReactNode; children: ReactNode }) {
  return (
    <ActionHint hint={reason} disabled>
      <button type="button" className="action secondary" aria-disabled="true">
        {children}
      </button>
    </ActionHint>
  );
}

export { ActionHint };

type ActionProps = {
  label: string;
  hint?: string;
  title: string;
  submit: string;
  children: ReactNode;
  apply: () => void;
  icon?: ReactNode;
};

// Use the same inspector and footer as nested resource creation. The parent
// stays mounted so cancelling returns to the original row, tab and draft.
export function PanelAction({
  label, hint, title, submit, children, apply, compact, submitDisabled, icon, onOpen,
}: ActionProps & { compact?: boolean; submitDisabled?: boolean; onOpen?: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <Dialog.Root open={open} disablePointerDismissal onOpenChange={(next) => {
      if (next) onOpen?.();
      setOpen(next);
    }}>
      <ActionHint hint={hint}>
        <Dialog.Trigger className={compact ? "text-link" : "action secondary"}>
          {icon}{label}
        </Dialog.Trigger>
      </ActionHint>
      {open && <Dialog.Portal container={document.querySelector<HTMLElement>(".console")}>
        <Dialog.Popup className="inspector dependency action-panel">
          <div className="panel-head">
            <Dialog.Title render={<strong />}>{title}</Dialog.Title>
            <Dialog.Close className="icon" aria-label="Close details"><X /></Dialog.Close>
          </div>
          <div className="tab-body">
            <InlineEdit dirty unsaved={false} submit={submit} submitDisabled={submitDisabled}
              cancel={() => setOpen(false)} apply={() => { apply(); setOpen(false); }}>
              <div className="section">{children}</div>
            </InlineEdit>
          </div>
        </Dialog.Popup>
      </Dialog.Portal>}
    </Dialog.Root>
  );
}

// A centred dialog is for a fixed action with nothing to configure.
export function Action({
  label, hint, title, submit, children, apply, danger = false, deletesRecord = false, icon,
}: ActionProps & { danger?: boolean; deletesRecord?: boolean }) {
  const [open, setOpen] = useState(false);
  const [blocked, setBlocked] = useState(false);
  const [error, setError] = useState("");
  return (
    <Dialog.Root
      open={open}
      onOpenChange={(next) => {
        if (next) setBlocked(deletesRecord && hasDraft());
        setOpen(next);
        setError("");
      }}
    >
      <ActionHint hint={hint}>
        <Dialog.Trigger className={"action secondary" + (danger ? " danger" : "")}>
          {icon}
          {label}
        </Dialog.Trigger>
      </ActionHint>
      <Dialog.Portal>
        <Dialog.Backdrop className="scrim" />
        <Dialog.Popup className="popup editor">
          <div className="editor-head">
            <Dialog.Title>{blocked ? "Unsaved changes" : title}</Dialog.Title>
            <Dialog.Close className="icon" aria-label="Close dialog">
              <X />
            </Dialog.Close>
          </div>
          {blocked ? (
            <Dialog.Description>Apply or cancel your changes before deleting this record.</Dialog.Description>
          ) : (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                e.stopPropagation();
                try {
                  apply();
                  setOpen(false);
                } catch (err) {
                  setError((err as Error).message);
                }
              }}
            >
              {children}
              {error && (
                <div role="alert"><Note severity="warning" title="Action failed">{error}</Note></div>
              )}
              <div className="editor-footer">
                <Dialog.Close className="secondary action">Cancel</Dialog.Close>
                <button type="submit" className={"primary action" + (danger ? " destructive" : "")}>
                  {submit}
                </button>
              </div>
            </form>
          )}
        </Dialog.Popup>
      </Dialog.Portal>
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
        pattern={".*\\S.*"}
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
}: {
  edited: boolean;
  value: ProfileColour;
  choose: (c: ProfileColour) => void;
}) {
  return (
    <div className="field">
      Colour
      <Choice
        label="Colour"
        value={value}
        edited={edited}
        onChange={(id) => choose(id as ProfileColour)}
        options={COLOURS.map((colour) => [
          colour,
          <span className={"colour-option " + colour}>
            <i aria-hidden />
            {PROFILE_COLOUR[colour].label}
          </span>,
        ])}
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
}: {
  page: Area | RecordProps["page"];
  item: { id: string; name: string };
  reason?: ReactNode;
  ctx: DetailProps;
  children?: ReactNode;
}) {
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
            ctx.go(page);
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

export function Duplicate({ page, dirty, link }: { page: Duplicable; dirty: boolean; link: LinkProps }) {
  const kind = page === "groups" ? "group" : creation[page];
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

export function NewProfile({ ctx, cancel }: { ctx: DetailProps; cancel: () => void }) {
  const [draft] = useState<Profile>(() => ({
    upstream_group: ctx.data.upstreamGroups[0]?.id,
    ...(ctx.copyFrom && !("purpose" in ctx.copyFrom || "values" in ctx.copyFrom) ? ctx.copyFrom : undefined),
    id: "",
    name: ctx.nameDraft[0],
    colour: nextColour(ctx.data.profiles),
  }));
  return <Membership record={{ page: "profiles", item: draft }} ctx={ctx} cancelNew={cancel} />;
}
export function InlineEdit({
  submit = "Apply Changes",
  submitDisabled = false,
  unsaved,
  dirty,
  cancel,
  apply,
  children,
}: {
  submit?: string;
  submitDisabled?: boolean;
  unsaved?: boolean;
  dirty: boolean;
  cancel: () => void;
  apply: () => void;
  children: ReactNode;
}) {
  const [error, setError] = useState("");
  // A successful create or an explicit Cancel may navigate synchronously.
  function finish(form: HTMLFormElement, action: () => void) {
    form.dataset.finishing = "";
    try {
      action();
      setError("");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      delete form.dataset.finishing;
    }
  }
  function clearSourceError(target: EventTarget) {
    if (target instanceof Element && target.closest('.source-heading button[aria-pressed="false"]')) setError("");
  }
  return (
    <form
      className="inline-edit"
      data-unsaved={(unsaved ?? dirty) || undefined}
      onReset={(e) => {
        e.preventDefault();
        finish(e.currentTarget, cancel);
      }}
      onInvalidCapture={(e) => {
        const group = (e.target as HTMLElement).closest("details");
        if (group) group.open = true;
      }}
      onChange={() => setError("")}
      onClick={(e) => clearSourceError(e.target)}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") clearSourceError(e.target);
      }}
      onSubmit={(e) => {
        e.preventDefault();
        e.stopPropagation();
        if (dirty && !submitDisabled) finish(e.currentTarget, apply);
      }}
    >
      {children}
      {dirty && (
        <div className="inline-footer">
          {error && (
            <div role="alert">
              <Note severity="warning" title="Changes not saved">{error}</Note>
            </div>
          )}
          <button type="reset" className="action">
            Cancel
          </button>
          <button className="primary action" type="submit" disabled={submitDisabled}>
            {submit}
          </button>
        </div>
      )}
    </form>
  );
}

const maxListBytes = 4 * 1024 * 1024;
function useListInput(format: FeedFormat, provider: boolean) {
  const [fromFile, setFromFile] = useState(false);
  const [typed, setTyped] = useState("");
  const [fileText, write] = useState<string | null>("");
  const [file, pick] = useState<File>();
  const [error, report] = useState("");
  useEffect(() => {
    if (!file) return;
    if (file.size > maxListBytes) return;
    let cancelled = false;
    void file.arrayBuffer().then(
      (bytes) => {
        if (cancelled) return;
        const text = new TextDecoder("utf-8", { ignoreBOM: true }).decode(bytes);
        if (!text.trim()) report("This file is empty.");
        else write(text);
      },
      () => {
        if (!cancelled) report("Could not read this file.");
      },
    );
    return () => {
      cancelled = true;
    };
  }, [file, write]);
  function clearFile() {
    pick(undefined);
    write("");
    report("");
  }
  function resetInput() {
    clearFile();
    setFromFile(false);
    setTyped("");
  }
  const ruleLabel = format === "misp-warninglist" ? "MISP warning list (JSON)" : "One rule per line";
  const label = provider ? "Picket export" : fromFile ? "List file" : ruleLabel;
  const input = (
    <div className="field">
      <div className="source-heading">
        {label}
        <div className="segments" role="group" aria-label="Import source">
          <button type="button" aria-pressed={!fromFile} onClick={() => setFromFile(false)}>
            {provider ? "Text" : "Rules"}
          </button>
          <button type="button" aria-pressed={fromFile} onClick={() => setFromFile(true)}>File</button>
        </div>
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
                  if (!selected) return;
                  write(null);
                  report(selected.size > maxListBytes ? "This file is too large for the offline demo. Choose a file up to 4 MiB." : "");
                  pick(selected);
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
          placeholder={provider ? "Paste a Picket export" : exampleRule(format)}
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
        />
      )}
      {provider ? (
        <p>Only matching Picket exports can be merged. Provider settings stay unchanged.</p>
      ) : fromFile ? (
        <p>Choose a list in the selected format or a matching Picket export.</p>
      ) : format === "suricata" ? (
        <p>The demo previews simple DNS and IP matches only.</p>
      ) : format === "misp-warninglist" && (
        <p>Use a JSON list with a type and a list of values. Only reference bundles can use these feeds.</p>
      )}
    </div>
  );
  return { input, resetInput, rules: fromFile ? fileText : typed, pendingImport: !!file || !!typed.trim() };
}

function ExportRules({ feed, ctx }: { feed: Feed; ctx: DetailProps }) {
  const available = ctx.data.rules.filter((r) => r.feed === feed.id).map((r) => r.text);
  const total = feed.idsRules ?? feedCount(feed);
  const partial = !!feed.provider && available.length < total;
  if (!available.length && !feed.source?.trim()) return <p>No source rules are available for this feed in the demo.</p>;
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
          {feed.format === "suricata" ? "Rules file" : feed.format === "misp-warninglist" ? "MISP list" : "List file"}
        </button>
        <button type="button" className="action secondary" disabled={!available.length} onClick={() => downloadList(feed, available, true, partial)}>
          <Download />
          JSON
        </button>
      </div>
    </>
  );
}

export function FeedSettings({ feed, ctx, cancelNew }: { feed?: Feed; ctx: DetailProps; cancelNew?: () => void }) {
  const [name, set] = ctx.nameDraft;
  const id = useDraftId(feed?.id);
  const [enabled, toggle] = useState(feed?.enabled !== false);
  const [category, setCategory] = useState<Category>(feed?.category ?? "mixed");
  const [choice, setFormat] = useState<FeedFormat>();
  const [provider, setProvider] = useState(feed?.provider ?? "");
  const [file, setFile] = useState(feed?.file ?? "");
  const source = ctx.data.providers.find((p) => p.id === provider);
  const repository = source?.values.source === "GitHub";
  const path = repository ? file.trim() : "response";
  const detected = source && ctx.demo.detectedFormat(source, path);
  const resolved = feed?.format ?? detected ?? choice ?? (!provider ? "adblock" : undefined);
  const format = resolved ?? "adblock";
  const { input, resetInput, rules, pendingImport } = useListInput(format, !!provider);
  const [transfer, show] = useState<"Import" | "Export">();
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
    show(undefined);
    setReplace(false);
  }
  function save() {
    if (!feed && repository && !path) throw Error("Enter a repository file.");
    if (!resolved) throw Error("Choose the file format.");
    if (feed && pendingImport && !importing) {
      show("Import");
      throw Error("Review the pending import before applying changes.");
    }
    if (pendingImport && hasDraft()) throw Error("Apply or cancel your changes in Records before importing.");
    if (rules === null) throw Error("Wait for a valid file or remove it.");
    if (pendingImport && !rules.trim()) throw Error("The selected input is empty. Switch back to review your draft.");
    const lines = rules.trim() ? parseList(rules, format, feed, replace) : [];
    const changes = { name: name.trim(), enabled, category, ...handling.changes() };
    if (feed) {
      if (settingsDirty) ctx.demo.editFeed(id, changes);
    } else
      ctx.demo.createFeed({
        ...changes,
        id,
        provider: provider || null,
        file: provider ? file.trim() || "response" : null,
        format,
      });
    const added = pendingImport ? ctx.demo.importRules(id, lines, replace || (!feed && !provider), importedSource(rules, format)) : 0;
    resetTransfer();
    set(name.trim());
    ctx.changed(
      settingsDirty
        ? feed ? "Changes saved" : "Created " + name.trim()
        : added
          ? "Imported " + countLabel(added, "rule")
          : replace && pendingImport ? "Imported comments only. No active rules." : "No new rules",
    );
    if (!feed) ctx.go("feeds", id);
  }
  return (
    <InlineEdit
      unsaved={
        feed ? undefined : !!(handling.dirty || name || provider || file || pendingImport || !enabled || category !== "mixed" || format !== "adblock")
      }
      dirty={settingsDirty || pendingImport}
      apply={save}
      submit={!feed ? "Create feed" : !importing || settingsDirty ? "Apply Changes" : replace ? "Replace rules" : "Merge rules"}
      cancel={
        cancelNew ??
        (() => {
          if (!feed) return;
          handling.reset();
          set(feed.name);
          toggle(feed.enabled !== false);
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
            options={feedCategories.map((c) => [c, <FeedCategory category={c} />])}
          />
        </div>
        <Toggle label="Enabled" edited={!!feed && enabled !== (feed.enabled !== false)} value={enabled} onChange={toggle} />
        {feed && handling.formatFields}
      </NameCard>
      {!feed && (
        <Section title="Import settings" icon={Download}>
          <div className="field">
            Source
            <Choice
              label="Source"
              value={provider}
              onChange={(v) => {
                if (v === provider || !discardInput()) return;
                setProvider(v);
                setFormat(undefined);
                setFile("");
              }}
              options={[["", "Manual"], ...ctx.data.providers.map((p) => [p.id, p.name] as [string, string])]}
            />
          </div>
          {repository && (
            <NameField label="Repository file" name={file} set={(v) => { setFile(v); setFormat(undefined); }} />
          )}
          {detected ? (
            <div className="meta-row"><span>Detected format</span><span>{formatNames[detected]}</span></div>
          ) : path && (
            <div className="field">
              Format
              <Choice label="Format" value={resolved ?? ""} inherited="Choose format…"
                onChange={(v) => setFormat(v as FeedFormat)} options={formatOptions} />
              {provider && <small>Couldn’t determine the format from this file.</small>}
            </div>
          )}
          {resolved && handling.formatFields}
          {provider && <p>Provider updates use example data. The preview makes no downloads.</p>}
        </Section>
      )}
      {resolved && handling.fields}
      {feed && (
        <Section title="Import and export" icon={ArrowLeftRight} action={<small>{feed.idsRules == null ? fmt(feedCount(feed)) + " active" : countLabel(feed.idsRules, "signature")}</small>}>
          <div className="feed-file">
            {(["Import", "Export"] as const).map((action) => {
              const label = (
                <>
                  {action === "Import" ? <Upload /> : <Download />}
                  {action}
                </>
              );
              return (
                <button
                  type="button"
                  className="action secondary"
                  key={action}
                  aria-expanded={transfer === action}
                  onClick={() => show(action === transfer ? undefined : action)}
                >
                  {label}
                </button>
              );
            })}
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
                      ["merge", "Merge"],
                      ["replace", "Replace"],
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
      )}
      {!feed && !provider && (
        <Section title="Import a list" icon={Upload}>
          {input}
        </Section>
      )}
    </InlineEdit>
  );
}

export function NewBundle({ ctx, cancel }: { ctx: DetailProps; cancel: () => void }) {
  const id = useDraftId();
  const copy = ctx.copyFrom && "purpose" in ctx.copyFrom ? ctx.copyFrom : undefined;
  const item = {
    id,
    name: copy ? copy.name + " copy" : "",
    purpose: copy?.purpose ?? "block",
    feeds: copy?.feeds,
    hot_max_mib: copy?.hot_max_mib,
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
}: {
  edited?: boolean;
  summary?: string;
  ordered?: boolean;
  showAll?: boolean;
  openRecord?: (id: string) => LinkProps;
  title: string;
  options: { id: string; name: string; label?: ReactNode; icon?: ReactNode; meta?: string }[];
  selected: string[];
  select: (ids: string[]) => void;
}) {
  const [expanded, expand] = useState(false);
  const byId = new Map(options.map((o) => [o.id, o]));
  const searchLabel = "Search " + title.toLowerCase();
  // Put existing selections first when opening, then keep the rows still while picking.
  const [snapshot, pin] = useState<Set<string>>();
  const pinned = snapshot ?? new Set(selected);
  const [search, setSearch] = useState("");
  const items = options.map((o) => o.id).sort((a, b) => Number(pinned.has(b)) - Number(pinned.has(a)));
  const chosen = selected.flatMap((id) => byId.get(id) ?? []);
  // Keep space for an identifiable name when labels are long or include icons.
  const limit = showAll ? chosen.length : chosen.some((o) => !!o.icon || o.name.length > 13) && chosen.length > 2 ? 1 : 3;
  return (
    <>
      <Combobox.Root
        multiple
        modal={false}
        items={items}
        value={selected}
        onValueChange={select}
        onOpenChange={(open) => {
          pin(open ? new Set(selected) : undefined);
          if (!open) setSearch("");
        }}
        inputValue={search}
        onInputValueChange={(value, details) => {
          if (!details.isItemPress) setSearch(value);
        }}
        itemToStringLabel={(id) => byId.get(id)?.name ?? id}
        filter={(id, query) => {
          const o = byId.get(id);
          return [o?.name, id, o?.meta].join(" ").toLowerCase().includes(query.trim().toLowerCase());
        }}
      >
        <div className="choice multi-choice" data-label={title}>
          <span className={showAll || expanded ? "chips" : "chips collapsed"}>
            {ordered && chosen.length > 1
              ? `${chosen.length} providers`
              : (summary ?? (
                  <>
                    {" "}
                    {!chosen.length && <span className="muted">Select {title.toLowerCase()}</span>}
                    {(expanded ? chosen : chosen.slice(0, limit)).map((o) => (
                      <span className="choice-tag" key={o.id} title={o.name}>
                        {o.icon}
                        <span className="tag-text">{o.label ?? o.name}</span>
                        {openRecord && (
                          <a
                            aria-label={"Open " + o.name}
                            title={"Open " + o.name}
                            {...openRecord(o.id)}
                          >
                            <ArrowUpRight size={14} />
                          </a>
                        )}
                      </span>
                    ))}
                    {chosen.length > limit && (
                      <button type="button" className="show-tags" aria-expanded={expanded} onClick={() => expand(!expanded)}>
                        {expanded ? "Show fewer" : `+${(chosen.length - limit)} more`}
                      </button>
                    )}
                  </>
                ))}{" "}
          </span>
          <Combobox.Trigger {...editMark(edited)} className="multi-trigger" aria-label={title}>
            <Combobox.Icon>
              <ChevronDown size={14} />
            </Combobox.Icon>
          </Combobox.Trigger>
        </div>
        <Combobox.Portal>
          <Combobox.Positioner className="floating" sideOffset={6} align="start" collisionPadding={8}>
            <Combobox.Popup className="popup choices multi-options">
              <label className="source-search">
                <Search />
                <Combobox.Input type="search" aria-label={searchLabel} placeholder={searchLabel} />
              </label>
              <Combobox.Empty>No matching {title.toLowerCase()}</Combobox.Empty>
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

function Membership({
  record,
  ctx,
  cancelNew,
}: {
  record:
    | { page: "profiles"; item: Profile }
    | { page: "bundles"; item: Pick<Bundle, "id" | "name" | "purpose" | "feeds" | "hot_max_mib"> };
  ctx: DetailProps;
  cancelNew?: () => void;
}) {
  const { data, demo, changed } = ctx;
  const {
    item: { id, name: original },
  } = record;
  const profile = record.page === "profiles" ? record.item : undefined;
  const bundle = record.page === "bundles" ? record.item : undefined;
  const [purpose, setPurpose] = useState<BundlePurpose>(bundle?.purpose ?? "block");
  const initialCap = String(bundle?.hot_max_mib ?? "");
  const capId = useId();
  const [cap, setCap] = useState(initialCap);
  const [source, setSource] = useState("");
  const [options, setOptions] = useState<Record<string, BundleFeed>>({});
  const [upstream, setUpstream] = useState(profile?.upstream_group ?? "");
  const [zones, setZones] = useState(profile?.forward_zones ?? []);
  const providers = (timing: string) =>
    (profile?.lookup_providers ?? []).filter((l) => l.timing === timing).flatMap((l) => l.provider ?? []);
  const [before, setBefore] = useState(providers("before_answer"));
  const [after, setAfter] = useState(providers("after_answer"));
  const attachments = [...before, ...after].map((provider) => ({
    ...profile?.lookup_providers?.find((l) => l.provider === provider),
    provider,
    timing: before.includes(provider) ? ("before_answer" as const) : ("after_answer" as const),
  }));
  const originalColour = profile?.colour ?? COLOURS[0];
  const [colour, choose] = useState(originalColour);

  const view = profile ? demo.profileView(ctx.copyFrom?.id ?? id) : undefined;
  const rules = useProfilePolicy(profile, view?.stored, view?.inherited);
  const dns = encryptedDns(data.settings.settings);
  const originalLog = view?.stored.query_log ?? "";
  const [log, setLog] = useState<string>(originalLog);
  const inherited = view?.inherited.query_log;
  const inheritedLog = (inherited && QUERY_LOG[inherited]?.label) || "Not set";
  const [name, set] = ctx.nameDraft;
  const savedDns = profile?.dns_name ?? id;
  const [typedDns, setDns] = useState<string>();
  const dnsName = typedDns ?? (cancelNew ? slugFromName(name, 63) : savedDns);
  const renaming = !!profile && !cancelNew && dnsName !== savedDns;
  const initial = profile?.block ?? bundle?.feeds?.flatMap((f) => f.feed ?? []) ?? [];
  const [selected, select] = useState(initial);
  const members = selected.map((feed) => options[feed] ?? bundle?.feeds?.find((m) => m.feed === feed) ?? { feed });
  const current = members.find((m) => m.feed === source) ?? members[0];
  const edgeBundle = purpose === "block" || purpose === "allow";
  const sourceFeed = current && data.feeds.find((f) => f.id === current.feed);
  const format = sourceFeed?.format;
  const types = format === "hosts" ? ["dns"] : format === "adblock" ? ["dns", "ip", "browser"] : ["dns", "ip"];
  function updateSource(patch: Partial<BundleFeed>) {
    if (current?.feed) setOptions({ ...options, [current.feed]: { ...current, ...patch } });
  }
  const [allowed, setAllowed] = useState(profile?.allow ?? []);
  const [trials, setTrials] = useState(profile?.trial_bundles ?? []);
  const eligible = profile
    ? trialChoices(
        {
          block: selected,
          trial_bundles: [],
          lookup_providers: valuesOf({ ...profile, lookup_providers: attachments }).lookup_providers,
        },
        data.bundles,
        data.lookupProviders,
      )
        .filter((c) => !c.blocked)
        .map((c) => c.bundle.id)
    : [];
  const usedBy = bundle ? data.profiles.filter((p) => profileBundles(p).includes(id)) : [];
  const identityChanged = renaming || colour !== originalColour || name !== original;
  const bundlesChanged =
    changedList(initial, selected) ||
    changedList(profile?.allow ?? [], allowed) ||
    changedList(profile?.trial_bundles ?? [], trials);
  const routingChanged =
    upstream !== (profile?.upstream_group ?? "") ||
    changedList(zones, profile?.forward_zones ?? []) ||
    changedList(before, providers("before_answer")) ||
    changedList(after, providers("after_answer"));
  const dirty =
    purpose !== (bundle?.purpose ?? "block") ||
    (cancelNew && profile && typedDns !== undefined && typedDns !== slugFromName(name, 63)) ||
    !!Object.keys(options).length ||
    rules.dirty ||
    routingChanged ||
    cap !== initialCap ||
    identityChanged ||
    bundlesChanged ||
    log !== originalLog;
  const showOverrides = !!profile && (!cancelNew || !!ctx.copyFrom);
  const filtered = showOverrides && ctx.overridesOnly;
  const overrideCount = rules.v.$overrides.length + (log ? 1 : 0);
  function save() {
    if (profile) {
      if (trials.some((t) => !eligible.includes(t)))
        throw Error("A trial bundle is in use by a before-answer lookup. Change the trial or provider scope first.");
      const changes = {
        ...rules.changes(),
        name: name.trim(),
        colour,
        dns_name: dnsName,
        upstream_group: upstream,
        forward_zones: zones,
        lookup_providers: attachments,
        allow: allowed,
        block: selected,
        trial_bundles: trials,
        query_log: log ? (log as Profile["query_log"]) : undefined,
      };
      if (cancelNew) {
        const id = demo.createProfile(changes);
        changed("Created " + changes.name);
        ctx.go("profiles", id);
        return;
      }
      demo.editProfile(id, changes);
      rules.discard();
    }
    if (bundle) {
      const limit = cap ? Number(cap) : null;
      const extra = { hot_max_mib: limit, feeds: members };
      if (members.some((m) => m.rule_types?.length === 0)) throw Error("Choose at least one rule type for each source feed.");
      if (cancelNew) {
        demo.createBundle({
          id,
          name: name.trim(),
          purpose,
          ...extra,
        });
        changed("Created " + name.trim());
        ctx.go("bundles", id);
        return;
      }
      demo.editBundle(id, name.trim(), extra);
      setOptions({});
      setCap(String(limit ?? ""));
    }
    set(name.trim());
    changed("Changes saved");
  }
  const title = profile ? "Profile" : "Bundle";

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
          options={data.bundles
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
    <InlineEdit
      dirty={!!cancelNew || dirty}
      unsaved={dirty}
      submit={cancelNew ? "Create " + title.toLowerCase() : "Apply Changes"}
      apply={save}
      cancel={
        cancelNew ??
        (() => {
          set(original);
          setDns(undefined);
          setUpstream(profile?.upstream_group ?? "");
          setZones(profile?.forward_zones ?? []);
          setCap(initialCap);
          setOptions({});
          setBefore(providers("before_answer"));
          setAfter(providers("after_answer"));
          choose(originalColour);
          setLog(originalLog);
          rules.discard();
          select(initial);
          setAllowed(profile?.allow ?? []);
          setTrials(profile?.trial_bundles ?? []);
        })
      }
    >
      {showOverrides && <OverrideFilter title="Profile settings" count={overrideCount} pending={rules.dirty || log !== originalLog} ctx={ctx} />}
      {(!filtered || identityChanged) && (
        <NameCard saved={cancelNew ? undefined : original} name={name} set={set}>
          {profile && (
            <>
              <label className="field">
                DNS name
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
          )}
          {bundle && cancelNew && (
            <div className="field">
              Purpose
              <Choice
                label="Purpose"
                value={purpose}
                onChange={(v) => {
                  setPurpose(v as BundlePurpose);
                  select([]);
                  setCap("");
                  setOptions({});
                }}
                options={[
                  ["block", "Block"],
                  ["allow", "Allow"],
                  ["reference", "Reference"],
                  ["lookup_scope", "Lookup scope"],
                  ["ids", "IDS"],
                ]}
              />
            </div>
          )}
          {bundle && !cancelNew && ["allow", "block"].includes(purpose) && (
            <p>Changes affect {usedBy.length === 1 ? "one profile" : `${usedBy.length} profiles`} using this bundle.</p>
          )}
        </NameCard>
      )}
      {profile ? (
        (!filtered || bundlesChanged) && (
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
              <p>Trial matches are recorded even when query logging is off.</p>
            )}
          </Section>
        )
      ) : (
        <>
          <Section title="Source feeds" icon={icons.feeds}>
            <MembershipChoices
              title="Source feeds"
              edited={bundlesChanged}
              options={data.feeds
                .filter((f) => acceptsFeed(purpose, f.format))
                .map((o) => ({
                  id: o.id,
                  name: o.name,
                  icon: <FeedIcon feed={o} />,
                  meta: o.enabled === false ? "Disabled" : feedSource(o),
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
            {purpose === "ids" && <p>Each feed’s rule handling determines which Suricata signatures are published.</p>}
          </Section>
          {purpose !== "ids" && (edgeBundle || current) && (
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
                      value={current.feed ?? ""}
                      options={selected.map((id) => {
                        const f = required(data.feeds.find((f) => f.id === id), "source feed");
                        return [
                          id,
                          <span className="row">
                            <FeedIcon feed={f} />
                            {f.name}
                          </span>,
                        ];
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
                    {format === "suricata" && (
                      <small>
                        {publishesIds(purpose)
                          ? sourceFeed?.idsMode === "drop"
                            ? "This feed ignores original Suricata (IDS) signatures."
                            : "Suricata (IDS) rules are published in a separate file."
                          : "Only extracted DNS and IP rules are available for this bundle."}
                      </small>
                    )}
                  </div>
                  {purpose === "block" && (
                    <div className="field">
                      <SettingLabel label="Storage" help="Memory avoids disk reads. Disk uses less memory. Automatic keeps frequently matched entries in memory within the bundle’s cap." />
                      <Choice
                        label="Storage"
                        value={current.tier ?? "hot"}
                        options={[
                          ["hot", "Memory"],
                          ["cold", "Disk"],
                          ["auto", "Automatic"],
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
      )}
      {profile && view && (!filtered || log || log !== originalLog) && (
        <Section title="DNS settings" icon={Server}>
          {!filtered && (
            <div className="field">
              Upstream group
              <Choice
                label="Upstream group"
                create={{ page: "groups", open: ctx.createDependency }}
                value={upstream}
                options={data.groups.map((g) => [g.id, g.name])}
                onChange={setUpstream}
                edited={!cancelNew && upstream !== profile.upstream_group}
              />
            </div>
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
              options={Object.entries(QUERY_LOG).map(([key, entry]) => [key, entry.label])}
            />
          </InheritedField>
        </Section>
      )}
      {profile && <ProfilePolicy policy={rules} data={data} filtered={filtered} />}
      {profile && (!filtered || routingChanged) && (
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
              options={data.lookups.filter((l) => !after.includes(l.id))}
              selected={before}
              select={setBefore}
              edited={!cancelNew && changedList(before, providers("before_answer"))}
            />
          </div>
          <div className="field">
            <SettingLabel label="After answering" help="Core checks the name after the device receives its answer. A match can raise an alert, but the reply has already been sent." />
            <MembershipChoices
              ordered
              title="After answering"
              options={data.lookups.filter((l) => !before.includes(l.id))}
              selected={after}
              select={setAfter}
              edited={!cancelNew && changedList(after, providers("after_answer"))}
            />
          </div>
        </SettingsGroup>
      )}
      {profile && !cancelNew && !filtered && <DnsAddresses data={data} name={savedDns} />}
      {!cancelNew && !filtered && <Duplicate page={record.page} dirty={dirty} link={ctx.duplicate(id)} />}
    </InlineEdit>
  );
}

export function Manage({ record, ctx }: { record: RecordProps; ctx: DetailProps }) {
  const { page, item } = record;
  const { demo, data } = ctx;
  const id = item.id;
  const dependencies =
    page === "profiles"
      ? data.networks.filter((n) => n.bindings.some((b) => b.profile === id))
      : page === "bundles"
        ? data.profiles.filter((p) => profileBundles(p).includes(id))
        : data.bundles.filter((b) => b.feeds?.some((f) => f.feed === id));
  const checkedBy = page === "bundles" && usesReference(data.safety, id);
  const providers = page === "bundles" ? demo.lookupUsers(id) : [];
  const reason = item.system ? (
    "System " + page + " cannot be deleted."
  ) : checkedBy ? (
    "Remove this reference bundle from Settings → Safety checks first."
  ) : providers.length ? (
    "Remove this bundle from the lookup scope of " + providers.map((p) => p.name).join(", ") + " first."
  ) : dependencies.length ? (
    page === "bundles" ? (
      <>
        Remove this bundle from {dependencies.length === 1 ? "profile" : "profiles"}{" "}
        {dependencies.map((v) => (
          <ProfileLabel key={v.id} data={data} id={v.id} />
        ))}{" "}
        before deleting.
      </>
    ) : (
      "Remove from " +
      (page === "profiles" ? "networks " : "bundles ") +
      dependencies.map((v) => v.name).join(", ") +
      " before deleting."
    )
  ) : (
    ""
  );
  return (
    <>
      {page === "feeds" ? <FeedSettings feed={item} ctx={ctx} /> : <Membership record={record} ctx={ctx} />}
      {!(page === "profiles" && ctx.overridesOnly) && (
        <DeleteResource page={page} item={item} reason={reason} ctx={ctx}>
          {page === "feeds" && item.provider
            ? "Its file will be excluded from future provider updates."
            : page === "profiles"
              ? "Device group and tag assignments for this profile will also be removed."
              : ""}
        </DeleteResource>
      )}
    </>
  );
}

export function HeldActions({ feed, ctx }: { feed: Feed; ctx: DetailProps }) {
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
