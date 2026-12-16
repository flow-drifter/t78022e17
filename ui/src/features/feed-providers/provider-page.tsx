// One feed provider (DESIGN §3 object page, journey 9): Overview (what needs attention, when it
// is checked), Files (its feeds, the ones to review, and every file it lists), Settings,
// Activity (its checks) and Advanced (the learned schedule and its backtest).
import * as React from "react";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { AttentionCallout } from "@/components/patterns/attention";
import { ImpactNote } from "@/components/patterns/impact";
import { Explain, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { QueryView } from "@/components/patterns/states";
import { StatusBadge } from "@/components/patterns/status";
import { ObjectTabs, useTab } from "@/components/patterns/tabs";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { ApiError } from "@/api/errors";
import { useDeleteEntity, useDownloadModules, useEntities, useEntity, useProviderStatuses } from "@/api/queries";
import type { FeedProviderDef, ModuleInfo, ResolvedView } from "@/api/types";
import { formatNumber } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { ConfigRollout } from "@/features/rollout/rollout";
import { useAsk } from "@/features/lists/ask";
import { DeleteObject } from "@/features/lists/delete";
import { EditFrame, draftLock, marked } from "@/features/lists/edit-frame";
import { NotSaved, useListsForm, type Inherit } from "@/features/lists/entity-form";
import { FEED_PROVIDER_LAYERS, presetRefOf, sameJson, type PresetRef } from "@/features/lists/inherit";
import type { FeedProviderSearch } from "@/features/lists/search";
import { PresetOf } from "@/features/presets/preset-link";
import { ProviderActivity } from "./activity";
import { ProviderAdvanced } from "./advanced";
import { PROVIDER_STATE, getProviderResolved, moduleDisplay, moduleFacts, pendingReview, providerFollowKey, providerState, triggerLabel, useFeedPresets, useProviderDraftResolved, useResolvedFeedProvider } from "./data";
import { ProviderInherits, presetNote, providerSettingLabel } from "./inherits";
import { FileBrowser, SelectionRules } from "./files";
import { CheckNowButton, CheckProgress, ProviderOverview, type CheckAsked } from "./overview";
import { ProviderFeeds } from "./review";
import { PROVIDER_LABELS, ProviderBasics, ProviderFiles, ProviderSource, ProviderTrigger, providerIssueAt, validateProvider, valueWords, type ProviderForm } from "./settings";
import { ProviderSteps } from "./steps";
import { Step } from "@/components/patterns/steps";
import { moduleSettingOf, overriddenIn } from "@/features/lists/settings";

/** The Files tab's three views: the provider's feeds, the ones waiting for a review, and its whole listing. */
function FilesTab({
  provider,
  module,
  search,
  locked,
}: {
  provider: FeedProviderDef;
  /** The provider's download module, once the modules are read. */
  module: ModuleInfo | undefined;
  search: FeedProviderSearch;
  /** Why the provider cannot be changed here now (its Settings hold a draft). */
  locked: string | null;
}) {
  const id = provider.id ?? "";
  const feeds = useEntities("feeds");
  const bundles = useEntities("bundles");
  const mine = (feeds.data ?? []).filter((f) => f.provider === id).length;
  const pending = feeds.data && bundles.data ? pendingReview(id, feeds.data, bundles.data).length : null;
  const show = search.show ?? "feeds";
  const views: { id: "feeds" | "review" | "all"; label: string; search: FeedProviderSearch }[] = [
    { id: "feeds", label: `Its feeds${feeds.data ? ` (${formatNumber(mine)})` : ""}`, search: { tab: "files" } },
    { id: "review", label: `To review${pending === null ? "" : ` (${formatNumber(pending)})`}`, search: { tab: "files", show: "review" } },
    { id: "all", label: "Every file listed", search: { tab: "files", show: "all" } },
  ];
  return (
    <>
      <nav aria-label="What to show" className="flex flex-wrap gap-2">
        {views.map((v) => (
          <Button key={v.id} asChild size="sm" variant={show === v.id ? "default" : "outline"}>
            <Link to="/feed-providers/$providerId" params={{ providerId: id }} search={v.search} aria-current={show === v.id ? "page" : undefined}>
              {v.label}
            </Link>
          </Button>
        ))}
      </nav>
      {show === "all" ? (
        <>
          <FileBrowser provider={provider} module={module} search={search} locked={locked} />
          <SelectionRules provider={provider} />
        </>
      ) : (
        // One list per view: what was selected in one is not carried into the other.
        <ProviderFeeds key={show} provider={provider} review={show === "review"} locked={locked} />
      )}
    </>
  );
}

function ProviderImpact({ api, feeds, inherits }: Readonly<{ api: ProviderForm; feeds: number | null; /** The draft names another preset (or none): what that means, in words. */ inherits?: string | null }>) {
  const saved = api.saved;
  // The source changes with the module, the preset it inherits from, or what is set here of the
  // module's settings (#70): never with what a control merely shows.
  const now = api.inheritance?.intent;
  const before = api.inheritance?.savedIntent;
  const sourceChanged = saved !== undefined && (api.v.module !== saved.module || (now && before ? !sameJson(now.config, before.config) || !sameJson(now.preset ?? null, before.preset ?? null) : JSON.stringify(api.v.config ?? {}) !== JSON.stringify(saved.config ?? {})));
  const selectionChanged = saved !== undefined && (JSON.stringify(api.v.files ?? []) !== JSON.stringify(saved.files ?? []) || JSON.stringify(api.v.exclude ?? []) !== JSON.stringify(saved.exclude ?? []));
  return (
    <ImpactNote
      title="What saving changes"
      unknown={feeds === null ? "How many feeds this provider has is still being read." : null}
      lines={[
        feeds !== null && `This provider has ${feeds === 1 ? "1 feed" : `${formatNumber(feeds)} feeds`}. Bundles built from them keep their entries until a check brings new content.`,
        sourceChanged && "The source changed: the next check is a first check, and every file is downloaded again.",
        saved !== undefined && api.v.proxy !== saved.proxy && "Changing the outbound route refreshes the provider's connections and downloads its files again.",
        selectionChanged && "Which files are taken changed: a file newly taken gets a feed that waits for a review, and a file no longer taken loses its feed. If feeds would be deleted, the form names them and asks first.",
        api.v.enabled === false && saved?.enabled !== false && "The provider is turned off: none of its feeds are checked or downloaded.",
        inherits,
      ]}
    />
  );
}

/** A provider with feeds cannot be deleted (core answers 409): say so, and how to get there. */
function DeleteProvider({ provider, api, feeds }: { provider: FeedProviderDef; api: ProviderForm; feeds: string[] | null }) {
  const id = provider.id ?? "";
  const remove = useDeleteEntity("feed-providers");
  if (!provider.system && feeds !== null && feeds.length > 0)
    return (
      <Panel title="Delete">
        <div className="space-y-2 text-body">
          <p>
            A provider cannot be deleted while it has feeds ({feeds.length <= 5 ? feeds.map(escapeControl).join(", ") : `${feeds.slice(0, 5).map(escapeControl).join(", ")} and ${formatNumber(feeds.length - 5)} more`}). Delete its feeds first:
            select them on the Files tab and choose Delete, which is one change to the provider.
          </p>
          <Explain>Deleting a feed removes its entries. Export on a feed's page keeps its entries and dates in a file.</Explain>
          <Button asChild variant="outline" size="sm">
            <Link to="/feed-providers/$providerId" params={{ providerId: id }} search={{ tab: "files" }}>
              Its feeds
            </Link>
          </Button>
        </div>
      </Panel>
    );
  return (
    <DeleteObject
      what="feed provider"
      name={provider.name || id}
      system={provider.system}
      uses={feeds === null ? { state: "loading" } : { state: "known", items: [] }}
      gone="The provider, its listing and its check history are removed. It has no feeds, so no bundle changes."
      remove={() => remove.mutateAsync(id)}
      back="/feed-providers"
      guard={api.guard}
    />
  );
}

type Ref = { module: string; preset: PresetRef | null };

/** Core's view of a draft that names `ref`, once it is the answer for that module and preset. */
function draftFor(view: ResolvedView | undefined, ref: Ref): ResolvedView | undefined {
  if (!view || !sameJson(presetRefOf(view.stored), ref.preset)) return undefined;
  return (view.stored as { module?: unknown } | null)?.module === ref.module ? view : undefined;
}

/**
 * Live defaults (#70) for a saved provider's form: the module and the preset the draft names
 * (they follow the form, Discard included). When either is another than the saved one, core is
 * asked what the draft would inherit, and the form follows that. What controls show where
 * nothing is inherited is the saved module's defaults: they are part of the form's starting
 * values, so they follow the saved provider, not the draft's module (a module chosen in the draft
 * is not a change made elsewhere).
 */
function useProviderInherit(provider: FeedProviderDef, view: ResolvedView, modules: ModuleInfo[] | undefined) {
  const savedRef: Ref = { module: provider.module ?? "", preset: presetRefOf(view.stored) };
  const [ref, setRef] = React.useState<Ref>(savedRef);
  const changed = !sameJson(ref, savedRef);
  const asked = useProviderDraftResolved(changed ? ref.module || undefined : undefined, ref.preset);
  const draft = changed ? draftFor(asked.data, ref) : undefined;
  const savedModule = modules?.find((m) => m.id === provider.module);
  const display = React.useMemo(() => moduleDisplay(savedModule), [savedModule]);
  const inherit = React.useMemo<Inherit>(() => ({ view, draft, layers: FEED_PROVIDER_LAYERS, display, read: (x) => getProviderResolved(x) }), [view, draft, display]);
  return {
    inherit,
    draft,
    module: modules?.find((m) => m.id === ref.module),
    preset: ref.preset,
    presetChanged: !sameJson(ref.preset, savedRef.preset),
    /** Follows the form's module and preset. */
    follow: (v: FeedProviderDef) => {
      const next: Ref = { module: v.module ?? "", preset: presetRefOf(v) };
      if (!sameJson(next, ref)) setRef(next);
    },
  };
}

/**
 * A provider save that stops taking a file deletes that file's feed: core refuses (409) and names
 * the feeds, and the save is sent again, confirmed, only after the reader has seen them.
 */
function confirmedSave(ask: ReturnType<typeof useAsk>["ask"]): Parameters<typeof useListsForm<"feed-providers">>[0]["save"] {
  return async (args, write) => {
    try {
      return await write(args);
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 409 || !/delete_unselected/.test(e.message)) throw e;
      const yes = await ask({
        title: "Delete the feeds this edit stops selecting?",
        body: (
          <>
            <p>{escapeControl(e.message.replace(/: save again with delete_unselected=true to confirm$/, "."))}</p>
            <p>Each deleted feed loses its entries, and the bundles that take it are built again without it.</p>
          </>
        ),
        confirmLabel: "Save and delete them",
        destructive: true,
      });
      if (!yes) throw new NotSaved();
      return write({ ...args, flags: { ...args.flags, delete_unselected: true } });
    }
  };
}

function ProviderBody({ provider, view, modules, search, asked, hasListing }: Readonly<{ hasListing: boolean; provider: FeedProviderDef; view: ResolvedView; modules: ModuleInfo[] | undefined; search: FeedProviderSearch; asked: CheckAsked }>) {
  const id = provider.id ?? "";
  const { ask, dialog } = useAsk();
  const allFeeds = useEntities("feeds");
  const bundles = useEntities("bundles");
  const feeds = allFeeds.data ? allFeeds.data.filter((f) => f.provider === id).map((f) => f.id ?? "") : null;
  const live = useProviderInherit(provider, view, modules);
  const api: ProviderForm = useListsForm({
    kind: "feed-providers",
    saved: view.effective as FeedProviderDef,
    inherit: live.inherit,
    what: "Feed provider",
    followKey: providerFollowKey,
    labels: PROVIDER_LABELS,
    validate: (v) => validateProvider(v, modules?.find((m) => m.id === v.module)),
    issueAt: providerIssueAt,
    save: confirmedSave(ask),
  });
  live.follow(api.v);
  const overridden = overriddenIn(api, { settingOf: moduleSettingOf, label: providerSettingLabel, say: (_, v) => valueWords(v) });
  const facts = moduleFacts(provider, modules, hasListing);
  const dynamic = (provider.trigger?.kind ?? "dynamic") === "dynamic";
  const pending = pendingReview(id, allFeeds.data ?? [], bundles.data ?? []).length;
  const tabs = [
    { id: "overview", label: "Overview" },
    ...(facts.listsFiles ? [{ id: "files", label: "Files", count: pending || undefined }] : []),
    { id: "settings", label: marked("Settings", api) },
    { id: "activity", label: "Activity" },
    { id: "advanced", label: "Advanced" },
  ] as const;
  const tab = useTab(tabs);
  return (
    <div className="space-y-4">
      {asked.note && (
        <p role={asked.note.tone === "failed" ? "alert" : "status"} data-slot="check-note" className={asked.note.tone === "failed" ? "rounded-md border border-critical/40 bg-critical-surface p-2 text-body text-critical-foreground" : "rounded-md border bg-muted/40 p-2 text-body"}>
          {asked.note.text}
        </p>
      )}
      {asked.since !== null && <CheckProgress id={id} since={asked.since} />}
      <ConfigRollout followKey={providerFollowKey(id)} title="This provider's settings on core" />
      {api.warnings.length > 0 && (
        <AttentionCallout
          item={{
            tone: "attention",
            title: api.warnings.length === 1 ? "Saved, with a warning from core" : `Saved, with ${api.warnings.length} warnings from core`,
            effect: api.warnings.map((w) => w.message).join(" · "),
          }}
        />
      )}
      <ObjectTabs tabs={tabs} value={tab} label="Feed provider" />
      <EditFrame
        api={api}
        tab={tab}
        label="Edit feed provider"
        saveLabel="Save feed provider"
        impact={<ProviderImpact api={api} feeds={feeds?.length ?? null} inherits={live.presetChanged ? presetNote(live.preset) : null} />}
        fields={
          <>
            <ProviderInherits view={view} source={live.draft ?? view} api={api} module={live.module} overridden={overridden} />
            <ProviderSteps api={api} overridden={overridden}>
              <ProviderBasics api={api} />
              <ProviderSource api={api} modules={modules} />
              <ProviderTrigger api={api} />
              <ProviderFiles hasListing={hasListing} api={api} module={modules?.find((m) => m.id === api.v.module)} />
              <Step id="basics">
                <DeleteProvider provider={provider} api={api} feeds={feeds} />
              </Step>
            </ProviderSteps>
          </>
        }
      >
        {tab === "files" ? (
          <FilesTab provider={provider} module={modules?.find((m) => m.id === provider.module)} search={search} locked={draftLock(api)} />
        ) : tab === "activity" ? (
          <ProviderActivity id={id} />
        ) : tab === "advanced" ? (
          <ProviderAdvanced id={id} dynamic={dynamic} />
        ) : (
          <ProviderOverview provider={provider} oneFile={facts.oneFile} listsFiles={facts.listsFiles} />
        )}
      </EditFrame>
      {dialog}
    </div>
  );
}

export function FeedProviderPage() {
  const { providerId = "" } = useParams({ strict: false });
  const search: FeedProviderSearch = useSearch({ strict: false });
  const navigate = useNavigate();
  const provider = useEntity("feed-providers", providerId);
  const resolved = useResolvedFeedProvider(providerId);
  const modules = useDownloadModules();
  const presets = useFeedPresets();
  const statuses = useProviderStatuses();
  // What Check now was asked and came to: shown above the tabs, whichever tab is open.
  const [asked, setAsked] = React.useState<CheckAsked>({ since: null, note: null });
  const p = provider.data;
  const hasListing = !!statuses.data?.find((s) => s.provider === providerId)?.listing;
  const facts = p ? moduleFacts(p, modules.data, hasListing) : null;
  // A link to the Files tab of a provider whose module lists no files shows its overview.
  React.useEffect(() => {
    if (statuses.isSuccess && facts?.known && !facts.listsFiles && search.tab === "files") void navigate({ to: "/feed-providers/$providerId", params: { providerId }, replace: true });
  }, [facts, statuses.isSuccess, search.tab, navigate, providerId]);
  const state = p ? providerState(p, statuses.data?.find((s) => s.provider === providerId)) : null;
  return (
    <div className="space-y-4">
      <PageHeader
        title={<SafeText>{p?.name || providerId}</SafeText>}
        documentTitle={p?.name || providerId}
        crumbs={[{ label: "Feed providers", to: "/feed-providers" }, { label: <SafeText>{p?.name || providerId}</SafeText> }]}
        badges={
          <PairBadges>
            <PairBadge k="Provider id" mono>
              {providerId}
            </PairBadge>
            {p && (
              <PairBadge k="Module" mono>
                {p.module}
              </PairBadge>
            )}
            {p && <PresetOf kind="feed" def={p} presets={presets.data} />}
            {p && <PairBadge k="Checked">{triggerLabel(p.trigger?.kind)}</PairBadge>}
            {p?.system && <StatusBadge>System</StatusBadge>}
            {state && <StatusBadge tone={PROVIDER_STATE[state].tone}>{PROVIDER_STATE[state].label}</StatusBadge>}
          </PairBadges>
        }
        about="A feed provider downloads lists from one source. Each file it takes is a feed; one check covers them all."
        actions={p ? <CheckNowButton id={providerId} onAsked={setAsked} /> : null}
      />
      <QueryView query={provider} what="The feed provider" rows={8}>
        {(saved) => (
          <QueryView query={resolved} what="Where the feed provider's settings come from" rows={8}>
            {(view) => <ProviderBody hasListing={hasListing} key={saved.id} provider={saved} view={view} modules={modules.data} search={search} asked={asked} />}
          </QueryView>
        )}
      </QueryView>
    </div>
  );
}
