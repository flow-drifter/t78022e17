// A new feed of one's own (DESIGN §6.8: creation is a page): a manual list written here, or a
// list imported from a file. A provider's feeds are not made here; its provider adds them.
import * as React from "react";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { Field } from "@/components/patterns/field";
import { FormSection } from "@/components/patterns/form";
import { FormShell } from "@/components/patterns/form-shell";
import { ImpactNote } from "@/components/patterns/impact";
import { Explain, PageHeader } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { errorMessage, hasIssues } from "@/api/errors";
import { request } from "@/api/http";
import { downloadCap, invalidateConfig, useEntities } from "@/api/queries";
import type { FeedDef, Imported } from "@/api/types";
import { LINE_FORMATS } from "@/lib/feed-formats";
import { formatBytes } from "@/lib/format";
import { EMPTY_SOURCE, HEADER_LINES, HEAD_BYTES, declaresSettings, hasSource, importBody, importSizeProblem, type ImportSourceValue } from "@/lib/import-file";
import { schemaDefault } from "@/lib/provenance";
import { CATEGORY, DOMAINS_AS, FEED_FORMAT, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { DraftMark } from "@/features/lists/ask";
import { useListsForm, type Inherit } from "@/features/lists/entity-form";
import { FEED_LAYERS } from "@/features/lists/inherit";
import { IdField, checkNameId, useDerivedId } from "@/features/lists/id-field";
import type { NewFeedSearch } from "@/features/lists/search";
import { feedFollowKey, getFeedResolved, importNewQuery, isPlainList, useFeedDraftResolved } from "./data";
import { DeclaredView, ImportIssues, ImportSource } from "./import";
import { PolicyPicker, type FeedForm } from "./rule-handling";
import { FEED_LABELS, FeedBasics, SafetyCheckSetting } from "./settings";

function NewManualList() {
  const navigate = useNavigate();
  const all = useEntities("feeds");
  const taken = React.useMemo(() => (all.data ?? []).map((f) => f.id ?? ""), [all.data]);
  const start = React.useMemo(() => ({ ...(schemaDefault("FeedDef") as FeedDef), provider: null, file: null }), []);
  // Live defaults (#70): what a manual list of the chosen format inherits, as core resolves it
  // (`POST feed-drafts/resolve`); the save sends only what is set here.
  const [format, setFormat] = React.useState(start.format ?? "adblock");
  const asked = useFeedDraftResolved(format, null);
  const drafted = asked.data && (asked.data.stored as { format?: unknown } | null)?.format === format ? asked.data : undefined;
  const inherit = React.useMemo<Inherit>(() => ({ view: drafted, layers: FEED_LAYERS, read: (x) => getFeedResolved(x) }), [drafted]);
  const api: FeedForm = useListsForm({
    kind: "feeds",
    start,
    inherit,
    what: "Feed",
    followKey: feedFollowKey,
    labels: FEED_LABELS,
    validate: (v) => checkNameId(v, taken, "feed"),
    onSaved: (id) => void navigate({ to: "/feeds/$feedId", params: { feedId: id } }),
  });
  if ((api.v.format ?? "adblock") !== format) setFormat(api.v.format ?? "adblock");
  const domainsSet = api.inheritance?.isSet("format_options.domains_as") ?? false;
  React.useEffect(() => {
    if (format !== "plain" && domainsSet) api.reset("format_options.domains_as");
    // Once per format chosen.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [format, domainsSet]);
  return (
    <FormShell form={api.form} unshown={api.unshown} label="New manual list" labels={api.labels} saveLabel="Create manual list" savingLabel="Creating…" guard={api.guard}>
      {api.held.scope(
        <>
          <FeedBasics api={api} formats={LINE_FORMATS} />
          <SafetyCheckSetting api={api} />
        </>,
      )}
      <ImpactNote
        title="What creating this list does"
        lines={["It starts with no file. Its page opens next, on the file: type the rules there and save.", "It reaches no device until a bundle takes it, and a profile uses that bundle."]}
      />
    </FormShell>
  );
}

/** Which reference bundles a new feed is checked against: its category's (null), or chosen ones. */
function CheckedAgainst({ value, onChange, category }: { value: string[] | null; onChange: (v: string[] | null) => void; category: string }) {
  const bundles = useEntities("bundles");
  const reference = (bundles.data ?? []).filter((b) => b.purpose === "reference").map((b) => b.id ?? "");
  const byCategory = category === "security" ? ["warn-common"] : [];
  return (
    <Field label="Checked against" help="Where the feed blocks, its entries are compared with reference bundles of names that should not be blocked. A security feed is checked against warn-common unless you choose otherwise.">
      {(control) => (
        <div {...control} role="group" className="space-y-2">
          <label className="flex items-center gap-2 text-body">
            <Switch checked={value !== null} onCheckedChange={(on) => onChange(on ? byCategory : null)} aria-label="Choose the reference bundles for this feed" /> Choose the reference bundles for this feed
          </label>
          {value === null ? (
            <p className="text-small text-muted-foreground">{byCategory.length ? `Follows the category: checked against ${byCategory.join(", ")}.` : "Follows the category: not checked."}</p>
          ) : (
            <div className="flex flex-wrap gap-x-4 gap-y-1.5 rounded-md border p-2">
              {reference.length === 0 && <span className="text-small text-muted-foreground">{bundles.data === undefined ? "Reading the bundles…" : "There is no reference bundle yet."}</span>}
              {reference.map((id) => (
                <label key={id} className="flex items-center gap-1.5 text-body">
                  <Checkbox checked={value.includes(id)} onCheckedChange={(on) => onChange(on === true ? [...value, id] : value.filter((x) => x !== id))} />
                  <span className="font-mono text-small">{escapeControl(id)}</span>
                </label>
              ))}
              {value.length === 0 && reference.length > 0 && <span className="text-small text-muted-foreground">None chosen: not checked.</span>}
            </div>
          )}
        </div>
      )}
    </Field>
  );
}

function ImportNewList() {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const guard = usePageDraftGuard();
  const [src, setSrc] = React.useState<ImportSourceValue>(EMPTY_SOURCE);
  const [name, setName] = React.useState("");
  const [format, setFormat] = React.useState("plain");
  const [category, setCategory] = React.useState("mixed");
  const [domainsAs, setDomainsAs] = React.useState("exact");
  const [strictHostnames, setStrictHostnames] = React.useState(false);
  const [rulePolicy, setRulePolicy] = React.useState<FeedDef["rule_policy"]>({});
  const [warnOn, setWarnOn] = React.useState<string[] | null>(null);
  const [failed, setFailed] = React.useState<string | null>(null);
  const kind = src.info?.kind ?? "list";
  const declared = src.info?.declared ?? null;
  const fileStem = src.file?.name.replace(/\.[^.]*$/, "") ?? "";
  const id = useDerivedId("feeds", name || declared?.name || fileStem, declared?.id && !name ? declared.id : undefined);
  const m = useMutation({
    mutationFn: async () => {
      setFailed(null);
      // A file core could not take is refused before it is read (api.md §7).
      const tooLarge = await importSizeProblem(src, await downloadCap(qc));
      if (tooLarge) throw new Error(tooLarge);
      // The body first: for a file the head did not cover, building it reads the rest, and the
      // kind found there picks the query (feeds.md §4: an export's own settings win).
      const { body, kind: sent } = await importBody(src);
      return request<Imported>("POST", "/feeds/import", { query: importNewQuery(sent, { id: id.id, name, format, category, domainsAs, strictHostnames, rulePolicy, warnOn }), body });
    },
    onSuccess: (r) => {
      invalidateConfig(qc, "feeds");
      guard.allowNext();
      // The new feed's Overview shows the update the import made, with what it added.
      void navigate({ to: "/feeds/$feedId", params: { feedId: r.feed }, search: { tab: "overview" } });
    },
    // Core's problems (a picked setting the file declares otherwise) are listed in the form.
    onError: (e) => {
      if (!hasIssues(e)) setFailed(errorMessage(e));
    },
  });
  const picks = isPlainList(kind) || kind === "misp-list";
  return guard.scope(
    <form
      aria-label="Import a list"
      className="space-y-4"
      onSubmit={(e) => {
        e.preventDefault();
        m.mutate();
      }}
    >
      <DraftMark dirty={hasSource(src)} />
      <FormSection title="The file" description="A JSON export or a file export of a feed, or a plain list of rules. An export brings its name, format, category and rule handling with it; for a plain list you choose them below.">
        <ImportSource
          value={src}
          onChange={(v) => {
            setSrc(v);
            setFailed(null);
            m.reset();
          }}
        />
        {declared && declaresSettings(kind) && (
          <div className="space-y-1">
            <p className="text-body">The new feed takes these settings from the file:</p>
            <DeclaredView d={declared} />
          </div>
        )}
        {src.info?.partial && hasSource(src) && (
          <Explain>
            Only the file's first {formatBytes(HEAD_BYTES)} were read to tell what it is; the rest is read when it is sent.{" "}
            {kind === "list" || kind === "file-export" ? (
              <>
                Its comment header goes on past them: if it says <Mono>picket-feed-export</Mono> within its first {HEADER_LINES} lines, it is a file export and brings its own settings (nothing chosen here is sent).
              </>
            ) : (
              <>
                If it holds <Mono>picket_feed</Mono> further on, it is a MISP export and brings its own settings (nothing chosen here is sent); if it holds <Mono>list</Mono>, it is a MISP warninglist and takes the selected hostname, category and safety check settings.
              </>
            )}
          </Explain>
        )}
      </FormSection>
      <FormSection title="The new feed" description="The import makes a manual list. Its id must be free.">
        <IdField state={id} label="New feed id" />
        <Field label="Name (optional)" help={declared?.name ? "Left empty, the file's own name is used." : "Left empty, the id is shown."}>
          {(control) => <Input {...control} value={name} onChange={(e) => setName(e.target.value)} placeholder={declared?.name ?? undefined} className="max-w-md" autoComplete="off" />}
        </Field>
        {isPlainList(kind) && (
          <Field label="Format" help="How the file's lines are read.">
            {(control) => <IdSelect {...control} value={format} onChange={(v) => setFormat(v ?? "plain")} options={LINE_FORMATS.map((f) => ({ value: f, label: label(FEED_FORMAT, f) }))} className="w-full sm:w-80" />}
          </Field>
        )}
        {isPlainList(kind) && format === "plain" && (
          <Field label="Names match" help="Whether a listed name stands for itself only or for every name under it too.">
            {(control) => <IdSelect {...control} value={domainsAs} onChange={(v) => setDomainsAs(v ?? "exact")} options={Object.entries(DOMAINS_AS).map(([value, t]) => ({ value, label: t.label }))} className="w-full sm:w-80" />}
          </Field>
        )}
        {picks && (
          <Field label="Strict hostnames" help="Require IDNA2008 for literal hostnames in this feed.">
            {(control) => <Switch {...control} checked={strictHostnames} onCheckedChange={setStrictHostnames} />}
          </Field>
        )}
        {picks && (
          <Field label="Category" help="What the list is about. It decides the default safety check.">
            {(control) => <IdSelect {...control} value={category} onChange={(v) => setCategory(v ?? "mixed")} options={Object.entries(CATEGORY).map(([value, t]) => ({ value, label: t.label }))} className="w-full sm:w-80" />}
          </Field>
        )}
        {picks && hasSource(src) && <CheckedAgainst value={warnOn} onChange={setWarnOn} category={category} />}
        {isPlainList(kind) && hasSource(src) && <PolicyPicker value={rulePolicy} onChange={setRulePolicy} />}
      </FormSection>
      <ImportIssues error={m.error} />
      {failed && (
        <p role="alert" className="rounded-md border border-critical/40 bg-critical-surface p-2 text-body text-critical-foreground">
          Not imported: <SafeText>{failed}</SafeText>
        </p>
      )}
      <ImpactNote title="What importing does" lines={["It makes a new manual list holding the file's entries, each rule type replaced by every later save.", "It reaches no device until a bundle takes it, and a profile uses that bundle."]} />
      <div data-slot="save-bar" className="flex flex-wrap items-center gap-2 border-t py-3">
        <Button type="submit" disabled={!hasSource(src) || !id.valid || m.isPending}>
          {m.isPending ? "Importing…" : "Import"}
        </Button>
        {!hasSource(src) && <span className="text-small text-muted-foreground">Choose a file or paste text first.</span>}
      </div>
      {guard.dialog}
    </form>,
  );
}

export function NewFeedPage() {
  const search: NewFeedSearch = useSearch({ strict: false });
  const start = search.start ?? "manual";
  const way = (id: "manual" | "import", text: string) => (
    <Link
      to="/new/feed"
      search={id === "manual" ? {} : { start: id }}
      aria-current={start === id ? "page" : undefined}
      className={start === id ? "rounded-md border border-primary bg-primary/10 px-3 py-1.5 text-body font-medium" : "rounded-md border px-3 py-1.5 text-body underline-offset-2 hover:underline"}
    >
      {text}
    </Link>
  );
  return (
    <div className="space-y-4">
      <PageHeader
        title={start === "import" ? "Import a list" : "New manual list"}
        crumbs={[{ label: "Feeds", to: "/feeds" }, { label: start === "import" ? "Import a list" : "New manual list" }]}
        description={
          <>
            A list of your own, kept on core: written here, or imported from a file. Lists downloaded from elsewhere come from a{" "}
            <Link to="/feed-providers" className="underline underline-offset-2">
              feed provider
            </Link>
            .
          </>
        }
      />
      <nav aria-label="How to start" className="flex flex-wrap gap-2">
        {way("manual", "Write it here")}
        {way("import", "Import a file")}
      </nav>
      {start === "import" ? <ImportNewList key="import" /> : <NewManualList key="manual" />}
    </div>
  );
}
