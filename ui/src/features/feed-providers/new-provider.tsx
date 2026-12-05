// Adding a source of lists (providers.md §3), as a page at /new/feed-provider: from a preset (a
// well-known list, set up in one step), from the URL of a list, or by setting up a provider for
// a repository or a URL by hand. What an install or an add did stays on the page, with links to
// what it made: an install can take minutes to complete, longer than a passing message lasts.
import * as React from "react";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Field } from "@/components/patterns/field";
import { FormSection } from "@/components/patterns/form";
import { FormShell } from "@/components/patterns/form-shell";
import { ImpactNote } from "@/components/patterns/impact";
import { Explain, PageHeader, Panel } from "@/components/patterns/page";
import { LoadingState, QueryView } from "@/components/patterns/states";
import { StatusBadge } from "@/components/patterns/status";
import { Mono, RichText, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { client, unwrap } from "@/api/http";
import { errorMessage } from "@/api/errors";
import { invalidateConfig, qk, useDownloadModules, useEntities } from "@/api/queries";
import type { FeedProviderDef, Issue, ModuleInfo } from "@/api/types";
import { schemaDefault } from "@/lib/provenance";
import { escapeControl } from "@/lib/text";
import { useListsForm, type Inherit } from "@/features/lists/entity-form";
import { FEED_PROVIDER_LAYERS } from "@/features/lists/inherit";
import { checkNameId } from "@/features/lists/id-field";
import type { NewFeedProviderSearch } from "@/features/lists/search";
import { getProviderResolved, moduleDisplay, moduleFacts, presetPendingText, providerFollowKey, useProviderDraftResolved } from "./data";
import { FeedTemplateForm, PROVIDER_LABELS, ProviderBasics, ProviderFiles, ProviderSource, ProviderTrigger, providerIssueAt, validateProvider, type ProviderForm } from "./settings";

const providerLink = (id: string, children: React.ReactNode) => (
  <Link to="/feed-providers/$providerId" params={{ providerId: id }} className="font-medium underline underline-offset-2">
    {children}
  </Link>
);
const feedLink = (id: string) => (
  <Link key={id} to="/feeds/$feedId" params={{ feedId: id }} className="font-medium underline underline-offset-2">
    <SafeText mono>{id}</SafeText>
  </Link>
);

function Warnings({ issues }: { issues: Issue[] }) {
  if (issues.length === 0) return null;
  return (
    <ul aria-label="Warnings from core" className="list-disc space-y-0.5 pl-5 text-small text-attention-foreground">
      {issues.map((w, i) => (
        <li key={i}>
          <SafeText>{w.message}</SafeText>
        </li>
      ))}
    </ul>
  );
}

// ---------------------------------------------------------------------------------------------
// Presets

type InstallResult = { provider?: string | null; feeds: string[]; bundle_added: boolean; pending?: Parameters<typeof presetPendingText>[0] | null; /** When the answer came: a list of presets read later knows more. */ at: number };

/** What an install did, kept under the preset until the page is left. */
function InstallOutcome({ r, bundle }: { r: InstallResult | { failed: string }; bundle?: string | null }) {
  if ("failed" in r)
    return (
      <p role="alert" data-slot="install-outcome" className="rounded-md border border-critical/40 bg-critical-surface p-2 text-small text-critical-foreground">
        Not installed: {r.failed}
      </p>
    );
  const waiting = r.pending?.state === "waiting";
  return (
    <div role="status" data-slot="install-outcome" className="space-y-1 rounded-md border bg-muted/40 p-2 text-small">
      <p className="font-medium">{!r.pending ? "Installed." : waiting ? "Installing: the provider is set up, and its feeds follow." : "Installed, but its feeds are not in the bundle."}</p>
      {r.feeds.length > 0 && (
        <p>
          {r.feeds.length === 1 ? "Feed" : "Feeds"}:{" "}
          {r.feeds.map((f, i) => (
            <React.Fragment key={f}>
              {i > 0 && ", "}
              {feedLink(f)}
            </React.Fragment>
          ))}
          {r.bundle_added && bundle ? (
            <>
              {" "}
              (added to the bundle <Mono>{bundle}</Mono>)
            </>
          ) : null}
          .
        </p>
      )}
      {r.pending && <p>{presetPendingText(r.pending)}</p>}
      {r.provider && <p>{providerLink(r.provider, "Open the provider")}</p>}
    </div>
  );
}

/** The install's answer, with what still waits taken from the presets once they were read after it. */
function outcomeOf(r: InstallResult | { failed: string }, pending: InstallResult["pending"], listReadAt: number): InstallResult | { failed: string } {
  if ("failed" in r) return r;
  return listReadAt > r.at ? { ...r, pending } : r;
}

function Presets() {
  const qc = useQueryClient();
  const presets = useQuery({
    queryKey: qk.presets,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feed-presets", { signal })),
    // A preset waiting for its feeds completes with a provider listing: poll until none waits.
    refetchInterval: (q) => (q.state.data?.some((p) => p.pending?.state === "waiting") ? 3000 : false),
  });
  const [results, setResults] = React.useState<Record<string, InstallResult | { failed: string }>>({});
  const install = useMutation({
    mutationFn: (id: string) => unwrap(client.POST("/api/ui/v1/feed-presets/{id}", { params: { path: { id } } })),
    onSuccess: (r, id) => {
      setResults((prev) => ({ ...prev, [id]: { ...r, at: Date.now() } }));
      invalidateConfig(qc);
      void qc.invalidateQueries({ queryKey: qk.presets });
    },
    onError: (e, id) => setResults((prev) => ({ ...prev, [id]: { failed: errorMessage(e) } })),
  });
  return (
    <Panel title="Presets" description="A preset sets up a well-known list in one step: an editable feed provider with its feeds (or a manual list), added to the bundle it names. Installing one again restores what it set up.">
      <QueryView query={presets} what="The presets" rows={4}>
        {(list) => (
          <ul className="divide-y" aria-label="Presets">
            {list.map((p) => (
              <li key={p.id} className="space-y-2 py-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 space-y-1">
                    <h3 className="flex flex-wrap items-center gap-2 text-body font-medium">
                      {p.title}
                      {p.installed && !p.pending && <StatusBadge tone="ok">Installed</StatusBadge>}
                      {p.pending?.state === "waiting" && <StatusBadge tone="info">Waiting for its feeds</StatusBadge>}
                      {p.pending && p.pending.state !== "waiting" && <StatusBadge tone="attention">Needs attention</StatusBadge>}
                    </h3>
                    <p className="text-small text-muted-foreground">
                      <RichText text={p.description} />
                    </p>
                    {p.bundle && (
                      <p className="text-small text-muted-foreground">
                        Its feeds go in the bundle <Mono>{p.bundle}</Mono>.
                      </p>
                    )}
                    {p.pending && !results[p.id] && <p className="text-small">{presetPendingText(p.pending)}</p>}
                  </div>
                  <Button size="sm" variant={p.installed ? "outline" : "default"} disabled={install.isPending} onClick={() => install.mutate(p.id)} aria-label={`${p.installed ? "Restore" : "Install"} ${p.title}`}>
                    {install.isPending && install.variables === p.id ? "Installing…" : p.installed ? "Restore" : "Install"}
                  </Button>
                </div>
                {(() => {
                  const res = results[p.id];
                  return res ? <InstallOutcome r={outcomeOf(res, p.pending ?? null, presets.dataUpdatedAt)} bundle={p.bundle} /> : null;
                })()}
              </li>
            ))}
          </ul>
        )}
      </QueryView>
    </Panel>
  );
}

// ---------------------------------------------------------------------------------------------
// A list at a URL

function AddUrl() {
  const qc = useQueryClient();
  const [url, setUrl] = React.useState("");
  const [name, setName] = React.useState("");
  const [feed, setFeed] = React.useState<Record<string, unknown>>({ format: "adblock" });
  const add = useMutation({
    // The name is the feed's: it goes with the feed's settings. (`name` beside `url` would name
    // a provider created for the URL, and is ignored when one exists; core names that provider
    // from the address.)
    mutationFn: () => unwrap(client.POST("/api/ui/v1/feed-providers-add-url", { body: { url: url.trim(), feed: name.trim() ? { ...feed, name: name.trim() } : feed } })),
    onSuccess: () => invalidateConfig(qc),
  });
  const urlValid = /^https:\/\/\S+$/i.test(url.trim());
  // Core takes a feed name of 1 to 128 characters without control characters (feeds/select.rs).
  // eslint-disable-next-line no-control-regex
  const nameProblem = Array.from(name.trim()).length > 128 ? "At most 128 characters." : /[\u0000-\u001f\u007f]/.test(name.trim()) ? "No control characters." : null;
  const valid = urlValid && nameProblem === null;
  const r = add.data;
  return (
    <Panel
      title="Add a list by its URL"
      description="A file on GitHub goes to the provider of its repository and branch, which is created if there is none. Any other URL becomes a provider of its own with one feed. A URL that already has a feed is left as it is."
    >
      <form
        className="space-y-4"
        aria-label="Add a list by URL"
        onSubmit={(e) => {
          e.preventDefault();
          if (valid && !add.isPending) add.mutate();
        }}
      >
        <Field label="Feed URL" required error={url && !urlValid ? "An https:// URL without spaces." : null} help="The address the list is downloaded from.">
          {(control) => <Input {...control} value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://raw.githubusercontent.com/owner/repo/main/list.txt" className="w-full max-w-xl font-mono" autoComplete="off" spellCheck={false} />}
        </Field>
        <Field label="Feed name (optional)" error={nameProblem} help="What the feed is called. Left empty, it is named after its file. A provider created for the URL is named after the address; rename it on its page.">
          {(control) => <Input {...control} value={name} onChange={(e) => setName(e.target.value)} className="w-full sm:w-96" />}
        </Field>
        <FormSection title="The feed's settings" description="What the list is, so it is read as such. A feed added again takes these.">
          <FeedTemplateForm value={feed} onChange={setFeed} disabled={add.isPending} idPrefix="au-feed" />
        </FormSection>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" disabled={!valid || add.isPending}>
            {add.isPending ? "Adding…" : "Add feed"}
          </Button>
          <Explain>The new feed is on and in no bundle: it is downloaded, and waits for a review before it blocks anything.</Explain>
        </div>
      </form>
      {add.error ? (
        <p role="alert" data-slot="add-url-outcome" className="mt-3 rounded-md border border-critical/40 bg-critical-surface p-2 text-body text-critical-foreground">
          Not added: {errorMessage(add.error)}
        </p>
      ) : null}
      {r && (
        <div role="status" data-slot="add-url-outcome" className="mt-3 space-y-2 rounded-md border bg-muted/40 p-3 text-body">
          {r.existing && r.feed ? (
            <p>
              Already added: feed {feedLink(r.feed)} of provider {providerLink(r.provider, <SafeText>{r.provider}</SafeText>)}; nothing changed.
            </p>
          ) : (
            <p>
              {r.created_provider ? "Created provider" : "Provider"} {providerLink(r.provider, <SafeText>{r.provider}</SafeText>)}
              {r.feed ? <>, feed {feedLink(r.feed)}.</> : ": its feed comes with the file's first listing."}
            </p>
          )}
          {r.notice && (
            <p className="rounded-md border border-attention/50 bg-attention-surface p-2">
              <RichText text={r.notice} />
            </p>
          )}
          <Warnings issues={r.outcome.warnings} />
          <p className="flex flex-wrap gap-2">
            <Button asChild size="sm">
              <Link to="/feed-providers/$providerId" params={{ providerId: r.provider }}>
                Open the provider
              </Link>
            </Button>
            {r.feed && (
              <Button asChild size="sm" variant="outline">
                <Link to="/feeds/$feedId" params={{ feedId: r.feed }}>
                  Open the feed
                </Link>
              </Button>
            )}
          </p>
        </div>
      )}
    </Panel>
  );
}

// ---------------------------------------------------------------------------------------------
// A provider set up by hand

function NewProviderForm({ modules }: { modules: ModuleInfo[] | undefined }) {
  const navigate = useNavigate();
  const all = useEntities("feed-providers");
  const taken = React.useMemo(() => (all.data ?? []).map((p) => p.id ?? ""), [all.data]);
  const start = React.useMemo(() => ({ ...(schemaDefault("FeedProviderDef") as FeedProviderDef), files: [] }), []);
  // Live defaults (#70): the module chosen, as core is asked what a provider of it inherits
  // (`POST download-modules/{module}/resolve`); the save sends only what is set here.
  const [chosen, setChosen] = React.useState("");
  const asked = useProviderDraftResolved(chosen || undefined, null);
  const drafted = asked.data && (asked.data.stored as { module?: unknown } | null)?.module === chosen ? asked.data : undefined;
  const display = React.useMemo(() => moduleDisplay(modules?.find((m) => m.id === chosen)), [modules, chosen]);
  const inherit = React.useMemo<Inherit>(() => ({ view: drafted, layers: FEED_PROVIDER_LAYERS, display, read: (x) => getProviderResolved(x) }), [drafted, display]);
  const api: ProviderForm = useListsForm({
    kind: "feed-providers",
    start,
    inherit,
    what: "Feed provider",
    followKey: providerFollowKey,
    labels: PROVIDER_LABELS,
    validate: (v) => ({ ...checkNameId(v, taken, "feed provider"), ...validateProvider(v, modules?.find((m) => m.id === v.module)) }),
    issueAt: providerIssueAt,
    onSaved: (id) => {
      const lists = modules && moduleFacts(api.v, modules).listsFiles;
      // A module that lists files is picked from on the Files tab; another's one file is read by its feed at once.
      void navigate({ to: "/feed-providers/$providerId", params: { providerId: id }, search: lists ? { tab: "files", show: "all" } : {} });
    },
  });
  const module = modules?.find((m) => m.id === api.v.module);
  if ((api.v.module ?? "") !== chosen) setChosen(api.v.module ?? "");
  return (
    <FormShell form={api.form} unshown={api.unshown} label="New feed provider" labels={api.labels} saveLabel="Create provider" savingLabel="Creating…" guard={api.guard}>
      {api.held.scope(
        <>
          <ProviderBasics api={api} />
          <ProviderSource api={api} modules={modules} />
          {api.v.module ? <ProviderFiles api={api} module={module} /> : null}
          <ProviderTrigger api={api} />
        </>,
      )}
      <ImpactNote
        title="What creating this provider does"
        lines={[
          moduleFacts(api.v, modules).oneFile
            ? "Its one file is read by one feed, created with the provider. The feed is on and in no bundle: it is downloaded at once, and blocks nothing until a bundle takes it."
            : "Core lists the source's files with the first check. Each file a pattern takes becomes a feed that is on and in no bundle: it waits for a review before it blocks anything.",
          "The first check runs right after it is created.",
        ]}
      />
    </FormShell>
  );
}

const STARTS = [
  { id: "preset", label: "From a preset", say: "A well-known list, set up in one step." },
  { id: "url", label: "A list at a URL", say: "Paste the address of one list." },
  { id: "module", label: "Set up a provider", say: "A repository or a URL, with every setting." },
] as const;

export function NewFeedProviderPage() {
  const search: NewFeedProviderSearch = useSearch({ strict: false });
  const start = search.start ?? "preset";
  const modules = useDownloadModules();
  return (
    <div className="space-y-4">
      <PageHeader
        title="Add a feed provider"
        crumbs={[{ label: "Feed providers", to: "/feed-providers" }, { label: "Add a feed provider" }]}
        description="A feed provider downloads lists from one source and keeps them up to date. Each file it takes is a feed."
      />
      <nav aria-label="How to start" className="grid gap-2 sm:grid-cols-3">
        {STARTS.map((s) => (
          <Link
            key={s.id}
            to="/new/feed-provider"
            search={{ start: s.id }}
            aria-current={start === s.id ? "page" : undefined}
            className={`rounded-md border p-3 text-body ${start === s.id ? "border-primary bg-muted" : "hover:bg-muted/50"}`}
          >
            <span className="block font-medium">{s.label}</span>
            <span className="block text-small text-muted-foreground">{s.say}</span>
          </Link>
        ))}
      </nav>
      {start === "preset" ? <Presets /> : start === "url" ? <AddUrl /> : modules.data === undefined && !modules.error ? <LoadingState rows={6} /> : <NewProviderForm modules={modules.data} />}
      {start === "module" && modules.error && !modules.data ? <Explain>Core's download modules could not be read ({escapeControl(errorMessage(modules.error))}), so the module is typed and its settings are edited as JSON.</Explain> : null}
    </div>
  );
}
