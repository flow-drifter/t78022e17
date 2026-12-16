// One lookup provider (DESIGN §3 object page): Overview (who asks it, its self-test, its state on
// core, Test now and Flush), Settings, and Activity. Creating one is a page at /new/lookup-provider.
import * as React from "react";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { PencilIcon, RotateCcwIcon, XIcon } from "lucide-react";
import { AttentionCallout } from "@/components/patterns/attention";
import { Field } from "@/components/patterns/field";
import { FormSection } from "@/components/patterns/form";
import { FormShell } from "@/components/patterns/form-shell";
import { ImpactNote, type Consumers } from "@/components/patterns/impact";
import { useInvestigation } from "@/components/patterns/investigation";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Explain, PageHeader } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { IdSelect } from "@/components/patterns/select";
import { LoadingState, QueryView } from "@/components/patterns/states";
import { StatusBadge } from "@/components/patterns/status";
import { ObjectTabs, useTab } from "@/components/patterns/tabs";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { errorMessage } from "@/api/errors";
import { invalidateConfig, useDeleteEntity, useEntities, useEntity } from "@/api/queries";
import type { LookupProviderDef, ResolvedView } from "@/api/types";
import { humanize } from "@/lib/format";
import { deepEqual } from "@/lib/merge";
import { schemaDefault } from "@/lib/provenance";
import { defaultValue, type SchemaRoot } from "@/lib/schema";
import { CATEGORY, LOOKUP_TIMING, label } from "@/lib/terms";
import { ConfigRollout } from "@/features/rollout/rollout";
import { DeleteObject, useUses } from "@/features/lists/delete";
import { EditFrame, LockNote, draftLock, marked } from "@/features/lists/edit-frame";
import { useListsForm, type Inherit } from "@/features/lists/entity-form";
import { moduleSettingOf, overriddenIn } from "@/features/lists/settings";
import { checkNameId } from "@/features/lists/id-field";
import { LOOKUP_LAYERS, keysOf, overridesOf, presetLayer, presetRefOf, presetTitle, rebase, sameJson, under, type PresetRef } from "@/features/lists/inherit";
import { ChangePresetDialog, InheritsPanel, PresetParams, RemovePresetDialog, presetOfView, type PresetField } from "@/features/lists/live";
import { Choice } from "@/features/network/choice";
import { PresetOf, presetLayerLink } from "@/features/presets/preset-link";
import type { NewFromPresetSearch } from "@/features/presets/search";
import { LookupActivity } from "./activity";
import { getResolved, lookupFollowKey, profilesAsking, providerWarnings, resetConnection, resolveDraft, useDraftResolved, useLookupModules, useResolvedProvider, type LookupModule, type Network } from "./data";
import { LookupOverview } from "./overview";
import { LOOKUP_LABELS, LookupBasics, LookupBehaviour, LookupConnection, configWords, sayLookup, validateLookup, type LookupForm } from "./settings";

/** The profiles that ask the provider, as the things a change to it reaches. */
function useConsumers(id: string, effect: (timing: "before_answer" | "after_answer") => string): Consumers {
  const profiles = useEntities("profiles");
  if (profiles.data === undefined) return profiles.error ? { state: "unknown", why: "the profiles could not be read" } : { state: "loading" };
  return {
    state: "known",
    items: profilesAsking(id, profiles.data).map(({ profile, timing }) => ({
      kind: "Profile",
      label: profile.name || profile.id || "",
      to: "/profiles/$profileId" as const,
      params: { profileId: profile.id ?? "" },
      effect: effect(timing),
    })),
  };
}

function LookupImpact({ id, clear, reconnects, inherits }: { id: string; clear: boolean; /** The draft changes how the service is reached. */ reconnects: boolean; /** The draft names another preset (or none): what it inherits from, in words. */ inherits?: string | null }) {
  const consumers = useConsumers(id, (t) => label(LOOKUP_TIMING, t).toLowerCase());
  return (
    <ImpactNote
      title="What saving changes"
      unknown={consumers.state === "known" ? null : consumers.state === "loading" ? "Which profiles ask this provider is still being read." : `Which profiles ask this provider is not known: ${consumers.why}.`}
      lines={[
        consumers.state === "known" &&
          (consumers.items.length === 0
            ? "No profile asks this provider, so no query is checked differently."
            : `Asked by ${consumers.items.map((c) => `${c.label} (${c.effect})`).join(", ")}: their lookups use the saved settings.`),
        inherits && `Once saved, it inherits from ${inherits}: every setting not overridden follows that, now and when a release changes it.`,
        "Edges use the settings once they apply the change; core uses them at once and runs the self-test.",
        clear
          ? "Cached verdicts are cleared: every edge and core ask the provider again about each name."
          : reconnects && "Cached verdicts are kept: a name already checked keeps the verdict the saved connection settings gave, until that verdict expires. Tick Clear cached verdicts on save to have every name asked again.",
      ]}
    />
  );
}

/** A setting by its path, in words: its label, or the module's setting under Connection. */
export function settingLabel(path: string): string {
  if (LOOKUP_LABELS[path] && path !== "config") return LOOKUP_LABELS[path];
  if (under(path, "config")) return `${LOOKUP_LABELS.config}: ${humanize(keysOf(path.slice("config.".length)).join(" ")).toLowerCase()}`;
  return humanize(path);
}

/** The settings a preset gives a provider, for a preset change's preview: the category and the module's settings (not its servers, which are a group). */
function presetFields(module: LookupModule | undefined): PresetField[] {
  const schema = module?.config_schema as SchemaRoot | undefined;
  const keys = Object.keys((schema as { properties?: Record<string, unknown> } | undefined)?.properties ?? {}).filter((k) => k !== "servers" && k !== "transport");
  return [{ path: "category", label: LOOKUP_LABELS.category ?? "Category", say: (v) => label(CATEGORY, typeof v === "string" ? v : "") }, ...keys.map((k) => ({ path: `config.${k}`, label: settingLabel(`config.${k}`), say: configWords }))];
}

/**
 * Where the provider's settings come from (#12, decision record 0220): the chain of layers, what
 * is set here, why a preset it names is not applied, Change preset… and Remove preset (saved with
 * the form), and Reset the connection to the preset (saved at once). A preset's changes in a later
 * release reach the provider on their own, so there is nothing to take from it by hand.
 */
function ProviderInherits({ view, source, api, module, locked }: { view: ResolvedView; /** What the draft inherits now (another preset's view while one is chosen). */ source: ResolvedView; api: LookupForm; module: LookupModule | undefined; /** Why the connection cannot be reset now (the Settings hold a draft). */ locked: string | null }) {
  const qc = useQueryClient();
  const action = useOutcome();
  const [open, setOpen] = React.useState<"change" | "remove" | null>(null);
  const stored = (view.stored ?? {}) as { id?: unknown };
  const id = typeof stored.id === "string" ? stored.id : "";
  const set = overridesOf(view, LOOKUP_LAYERS);
  // The group a `dns` provider names is its own, not the preset's: Reset the connection keeps it.
  const inConnection = set.filter((p) => under(p, "config") && !under(p, "config.servers"));
  const savedPreset = presetLayer(view);
  const title = presetTitle(view);
  const named = presetRefOf(view.stored)?.id ?? null;
  const draftPreset = presetRefOf(api.v);
  const changed = !sameJson(draftPreset, presetRefOf(view.stored));
  const current = presetOfView(source);
  const fields = presetFields(module);
  const isSet = (p: string) => api.inheritance?.isSet(p) ?? false;
  const intent = api.inheritance?.intent ?? {};
  return (
    <InheritsPanel
      view={source}
      own="This provider"
      what="provider"
      onInherit={(keys) => keys.forEach(api.reset)} items={overriddenIn(api, { settingOf: (x) => (under(x, "config.servers") ? null : moduleSettingOf(x)), label: settingLabel, say: (x, v) => sayLookup(api.v, x, v) })}
      preset={presetLayerLink("lookup", module?.id)}
    >
      {view.preset_problem && (
        <AttentionCallout
          className="w-full"
          item={{
            tone: "critical",
            title: `The preset ${title || named || ""} is not applied`,
            effect: `${view.preset_problem}. Core keeps running the provider with the last definition it applied until the preset builds again.`,
            next: changed && draftPreset === null ? "Removed in the draft: save to run without a preset." : "Choose its parameters again, or another preset, with Change preset…, or remove it.",
          }}
        />
      )}
      {module && module.presets.length > 0 && (
        <Button type="button" variant="outline" size="sm" onClick={() => setOpen("change")}>
          <PencilIcon /> {draftPreset ? "Change preset…" : "Inherit from a preset…"}
        </Button>
      )}
      {draftPreset && (
        <Button type="button" variant="outline" size="sm" onClick={() => setOpen("remove")}>
          <XIcon /> Remove preset
        </Button>
      )}
      {savedPreset && !changed && (
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={action.busy || !!locked || inConnection.length === 0}
          title={locked ?? undefined}
          onClick={() =>
            void action.run(
              { doing: "Taking the connection's overrides out…", done: `The connection follows the preset ${title} again`, failed: "The connection was not changed" },
              async () => {
                const outcome = await resetConnection(id);
                invalidateConfig(qc, "lookup-providers");
                return outcome;
              },
            )
          }
        >
          <RotateCcwIcon /> Inherit the whole connection
        </Button>
      )}
      {changed && (
        <p className="w-full text-small text-muted-foreground" data-slot="preset-note">
          {presetNote(draftPreset)}
        </p>
      )}
      {savedPreset && !changed && (
        <p className="w-full text-small text-muted-foreground">
          {inConnection.length === 0
            ? `Nothing in the connection is overridden: it is the preset ${title}'s.`
            : `Inherit the whole connection saves at once: the ${connectionCount(inConnection.length)} overridden here go, and the preset ${title}'s apply. Verdicts already cached stay until they expire; Flush cached verdicts on Overview has every name asked again.`}
        </p>
      )}
      {locked && savedPreset && !changed && <LockNote locked={locked} what="inheriting the whole connection saves this provider too" />}
      <OutcomeNote outcome={action.outcome} onDismiss={action.clear} className="w-full" />
      {open === "change" && module && (
        <ChangePresetDialog
          heading={draftPreset ? "Change preset" : "Inherit from a preset"}
          description="Every setting not overridden follows the preset you choose. Nothing is saved until you save the provider."
          presets={module.presets}
          current={draftPreset}
          view={source}
          resolve={(preset) => resolveDraft({ ...intent, module: module.id, preset })}
          queryKey={["lookup-resolve", "change", id]}
          fields={fields}
          isSet={isSet}
          onApply={(p) => {
            api.set("preset", p);
            setOpen(null);
          }}
          onClose={() => setOpen(null)}
        />
      )}
      {open === "remove" && module && (
        <RemovePresetDialog
          title={current ? `Preset ${current.title} (${current.id})` : "The preset"}
          view={source}
          resolve={() => resolveDraft({ ...intent, module: module.id, preset: null })}
          queryKey={["lookup-resolve", "remove", id]}
          fields={fields}
          isSet={isSet}
          onApply={() => {
            api.set("preset", null);
            setOpen(null);
          }}
          onClose={() => setOpen(null)}
        />
      )}
    </InheritsPanel>
  );
}

/** What the module's form shows where nothing is inherited: the module's own defaults (it applies them to what it isn't given). */
function moduleDisplay(module: LookupModule | undefined): unknown {
  const schema = module?.config_schema as SchemaRoot | undefined;
  return schema ? { config: defaultValue(schema, schema) ?? {} } : undefined;
}

function DeleteProvider({ provider, api }: { provider: LookupProviderDef; api: LookupForm }) {
  const id = provider.id ?? "";
  const remove = useDeleteEntity("lookup-providers");
  return (
    <DeleteObject
      what="lookup provider"
      name={provider.name || id}
      uses={useUses("lookup-provider", id)}
      gone="The provider and its cached verdicts are removed. Names are no longer checked with it."
      remove={() => remove.mutateAsync(id)}
      back="/lookup-providers"
      guard={api.guard}
    />
  );
}

function ProviderBody({ provider, view, modules, net }: { provider: LookupProviderDef; view: ResolvedView; modules: LookupModule[]; net: Network }) {
  const id = provider.id ?? "";
  // Core clears a provider's cached verdicts only when the save asks for it (#189): off unless ticked.
  const [clear, setClear] = React.useState(false);
  const module = modules.find((m) => m.id === provider.module);
  const display = React.useMemo(() => moduleDisplay(module), [module]);
  // The preset the draft names (it follows the form, Discard included): when it is another than
  // the saved one, core is asked what the draft would inherit, and the form follows that.
  const saved = presetRefOf(view.stored);
  const [preset, setPreset] = React.useState<PresetRef | null>(saved);
  const changed = !sameJson(preset, saved);
  const asked = useDraftResolved(changed ? (provider.module ?? undefined) : undefined, preset);
  const draft = changed && asked.data && sameJson(presetRefOf(asked.data.stored), preset) ? asked.data : undefined;
  const inherit = React.useMemo<Inherit>(() => ({ view, draft, layers: LOOKUP_LAYERS, display, read: (x) => getResolved(x) }), [view, draft, display]);
  const api: LookupForm = useListsForm({
    kind: "lookup-providers",
    saved: view.effective as LookupProviderDef,
    what: "Lookup provider",
    followKey: lookupFollowKey,
    labels: LOOKUP_LABELS,
    validate: validateLookup,
    flags: () => (clear ? { clear_cached_verdicts: true } : undefined),
    onSaved: () => setClear(false),
    inherit,
  });
  const formPreset = presetRefOf(api.v);
  if (!sameJson(formPreset, preset)) setPreset(formPreset);
  const inv = useInvestigation({ sources: ["metrics"], windowsOnly: true });
  const tabs = [
    { id: "overview", label: "Overview" },
    { id: "settings", label: marked("Settings", api) },
    { id: "activity", label: "Activity" },
  ] as const;
  const tab = useTab(tabs);
  // What the save sends for the connection against what is stored: a change of what is set
  // here, not of what is shown (an inherited value never counts).
  const reconnects = !deepEqual(api.inheritance?.intent.config, api.inheritance?.savedIntent?.config);
  return (
    <div className="space-y-4">
      <ConfigRollout followKey={lookupFollowKey(id)} title="This provider's settings on their way to the edges" />
      {api.warnings.length > 0 && (
        <AttentionCallout
          item={{
            tone: "attention",
            title: api.warnings.length === 1 ? "Saved, with a warning from core" : `Saved, with ${api.warnings.length} warnings from core`,
            effect: api.warnings.map((w) => w.message).join(" · "),
          }}
        />
      )}
      <ObjectTabs tabs={tabs} value={tab} label="Lookup provider" />
      <EditFrame
        api={api}
        tab={tab}
        label="Edit lookup provider"
        saveLabel="Save lookup provider"
        showImpact={clear}
        impact={<LookupImpact id={id} clear={clear} reconnects={reconnects} inherits={changed ? inheritsWords(preset, module) : null} />}
        actions={
          <label className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-body">
            <Checkbox checked={clear} onCheckedChange={(on) => setClear(on === true)} /> Clear cached verdicts on save
            <span className="text-small text-muted-foreground" data-slot="clear-hint">
              {reconnects ? "(the connection settings changed: without this, verdicts cached with the saved ones stay)" : "(without this, a save keeps them)"}
            </span>
          </label>
        }
        fields={
          <>
            <ProviderInherits view={view} source={draft ?? view} api={api} module={module} locked={draftLock(api)} />
            <LookupBasics api={api} />
            <LookupConnection api={api} module={module} />
            <LookupBehaviour api={api} />
            <DeleteProvider provider={provider} api={api} />
          </>
        }
      >
        {tab === "activity" ? <LookupActivity provider={provider} inv={inv} /> : <LookupOverview provider={provider} warnings={providerWarnings(provider, modules, net)} />}
      </EditFrame>
    </div>
  );
}

/** The upstream groups and upstreams, for a provider whose servers come from a group. */
function useNetwork(): Network {
  const groups = useEntities("upstream-groups");
  const upstreams = useEntities("upstreams");
  return { groups: groups.data, upstreams: upstreams.data };
}

export function LookupProviderPage() {
  const { providerId = "" } = useParams({ strict: false });
  const provider = useEntity("lookup-providers", providerId);
  const resolved = useResolvedProvider(providerId);
  const modules = useLookupModules();
  const net = useNetwork();
  const p = provider.data;
  const warnings = p ? providerWarnings(p, modules.data ?? [], net) : [];
  return (
    <div className="space-y-4">
      <PageHeader
        title={<SafeText>{p?.name || providerId}</SafeText>}
        documentTitle={p?.name || providerId}
        crumbs={[{ label: "Lookup providers", to: "/lookup-providers" }, { label: <SafeText>{p?.name || providerId}</SafeText> }]}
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
            {p && <PresetOf kind="lookup" module={p.module} def={p} presets={modules.data?.find((m) => m.id === p.module)?.presets} />}
            {p && <PairBadge k="Category">{label(CATEGORY, p.category ?? "security")}</PairBadge>}
            {warnings.length > 0 && <StatusBadge tone="attention">Unencrypted</StatusBadge>}
          </PairBadges>
        }
        description="An external service asked whether a name is bad. A profile decides when it is asked: before answering, where it can block, or after answering, where it can only alert."
      />
      <QueryView query={provider} what="The lookup provider" rows={8}>
        {(saved) => (
          <QueryView query={resolved} what="Where the lookup provider's settings come from" rows={8}>
            {(view) => <ProviderBody key={saved.id} provider={saved} view={view} modules={modules.data ?? []} net={net} />}
          </QueryView>
        )}
      </QueryView>
    </div>
  );
}

/** A lookup module's preset as one choice: presets are per module, so the choice names both. */
const choiceOf = (module: string, preset: string) => `${module}/${preset}`;

/**
 * "Start from": a preset of any module, or none. A preset says which module the provider is of, so
 * it is chosen first; only its reference is saved. Core builds its connection settings and category
 * from the parameters, as each release does, and what it gives shows in the settings below.
 */
function StartFrom({ modules, module, value, onChange, problem, field }: { modules: LookupModule[]; module: string; value: PresetRef | null; onChange: (module: string, p: PresetRef | null) => void; problem: string | null | undefined; field: { id: string; error: string | null } }) {
  const all = modules.flatMap((m) => m.presets.map((p) => ({ m, p })));
  if (all.length === 0) return null;
  const preset = all.find(({ m, p }) => m.id === module && p.id === value?.id)?.p;
  return (
    <FormSection
      title="Start from"
      description="A preset gives the connection settings and the category from a few parameters. The provider inherits them as Picket builds them: a later release's change to the preset reaches it without a save, except where it overrides a setting."
      errors={problem ? 1 : 0}
    >
      <Choice
        legend="Start from"
        options={[...all.map(({ m, p }) => ({ value: choiceOf(m.id, p.id), label: `${p.title} (${p.id})`, help: p.description })), { value: "", label: "No preset", help: "Choose the module and set how the service is asked yourself." }]}
        value={value ? choiceOf(module, value.id) : ""}
        onChange={(x) => {
          const to = all.find(({ m, p }) => choiceOf(m.id, p.id) === x);
          onChange(to?.m.id ?? module, to ? { id: to.p.id, params: {} } : null);
        }}
        field={field}
      />
      {preset && value && <PresetParams schema={preset.params_schema} value={value.params} onChange={(params) => onChange(module, { id: value.id, params })} idPrefix="preset" />}
      {problem && (
        <p role="alert" className="text-small text-critical-foreground" data-slot="preset-problem">
          Core cannot apply this preset: {problem}
        </p>
      )}
    </FormSection>
  );
}

function NewProviderForm({ modules, unavailable, from }: { modules: LookupModule[]; unavailable: unknown; /** What the address asks to start from: a preset, and core's view of a draft with it. */ from: { module: string; preset: PresetRef; view: ResolvedView | undefined } | null }) {
  const navigate = useNavigate();
  const all = useEntities("lookup-providers");
  const taken = React.useMemo(() => (all.data ?? []).map((p) => p.id ?? ""), [all.data]);
  // Started from a preset, the form begins with what the preset gives: nothing is unsaved yet.
  const start = React.useMemo(() => {
    const none = schemaDefault("LookupProviderDef") as LookupProviderDef;
    if (!from) return none;
    const named = { ...none, module: from.module, preset: from.preset };
    return from.view ? rebase(named, [], from.view.inherited, LOOKUP_LAYERS, moduleDisplay(modules.find((m) => m.id === from.module))) : named;
  }, [from, modules]);
  // The module and the preset, as core is asked what they give (`POST lookup-modules/{module}/resolve`).
  // They follow the form's values (set below), so Discard changes puts them back too.
  const [choice, setChoice] = React.useState<{ module: string; preset: PresetRef | null }>({ module: from?.module ?? "", preset: from?.preset ?? null });
  const draft = useDraftResolved(choice.module || undefined, choice.preset);
  // Core's answer for this module and preset (not an earlier choice's, kept while this one is read).
  const drafted = draft.data && (draft.data.stored as { module?: unknown } | null)?.module === choice.module && sameJson(presetRefOf(draft.data.stored), choice.preset) ? draft.data : undefined;
  const module = modules.find((m) => m.id === choice.module);
  const display = React.useMemo(() => moduleDisplay(module), [module]);
  const inherit = React.useMemo<Inherit>(() => ({ view: drafted, layers: LOOKUP_LAYERS, display, read: (x) => getResolved(x) }), [drafted, display]);
  const api: LookupForm = useListsForm({
    kind: "lookup-providers",
    start,
    what: "Lookup provider",
    followKey: lookupFollowKey,
    labels: LOOKUP_LABELS,
    validate: (v) => ({
      ...checkNameId(v, taken, "lookup provider"),
      ...(v.module ? {} : { module: "Choose the module." }),
      ...validateLookup(v),
    }),
    onSaved: (id) =>
      void navigate({
        to: "/lookup-providers/$providerId",
        params: { providerId: id },
      }),
    inherit,
  });
  const f = api.field("module");
  const now = { module: api.v.module ?? "", preset: presetRefOf(api.v) };
  if (!sameJson(now, choice)) setChoice(now);
  // What a dns provider doesn't take, set while another module was chosen: a trust store (its
  // servers carry their own) and the HTTP routes (#66: its queries follow its servers' group).
  // Core refuses each; between HTTP modules they stay.
  const clearForDns = () => {
    api.set("trust_store", null);
    api.reset("proxy");
    api.reset("dns_group");
  };
  const setModule = (id: string) => {
    if (id === (api.v.module ?? "")) return;
    api.set("module", id);
    // A dns provider's servers carry their own trust: core refuses a store on it.
    if (id === "dns") clearForDns();
    // Another module's settings set here mean nothing to this one.
    api.reset("config");
  };
  return (
    <FormShell form={api.form} unshown={api.unshown} label="New lookup provider" labels={api.labels} saveLabel="Create lookup provider" savingLabel="Creating…" guard={api.guard}>
      {api.held.scope(
        <>
          <StartFrom
            modules={modules}
            module={choice.module}
            value={choice.preset}
            onChange={(m, preset) => {
              setModule(m);
              api.set("preset", preset);
            }}
            problem={drafted?.preset_problem}
            field={api.field("preset")}
          />
          <LookupBasics api={api} />
          {/* A preset is of one module: there is nothing to choose while one is named. */}
          {!choice.preset && (
            <FormSection title="Module" errors={api.errorsIn(["module"])}>
              <Field id={f.id} label="Module" required error={f.error} help="The kind of service: how it is asked and how its answers are read. It cannot be changed after the provider is created.">
                {(control) =>
                  modules.length > 0 ? (
                    <IdSelect
                      {...control}
                      value={api.v.module || null}
                      nullable
                      noneLabel="Choose a module"
                      className="w-full sm:w-80"
                      options={modules.map((m) => ({ value: m.id }))}
                      onChange={(v) => setModule(v ?? "")}
                    />
                  ) : (
                    <input
                      {...control}
                      className="h-9 w-full rounded-md border bg-background px-3 font-mono text-body sm:w-80"
                      value={api.v.module ?? ""}
                      onChange={(e) => {
                        api.set("module", e.target.value);
                        if (e.target.value === "dns") clearForDns();
                      }}
                      placeholder="http_json"
                      autoComplete="off"
                    />
                  )
                }
              </Field>
              {unavailable ? <Explain>Core's lookup modules could not be read ({errorMessage(unavailable)}), so the module is typed and its settings are edited as JSON.</Explain> : null}
            </FormSection>
          )}
          {api.v.module ? <LookupConnection api={api} module={module} /> : null}
          <LookupBehaviour api={api} />
        </>,
      )}
      <ImpactNote
        title="What creating this provider does"
        lines={[
          "No query is checked with it until a profile attaches it, to be asked before or after answering.",
          choice.preset ? "Only what is overridden is saved with the preset's name: the preset's settings stay the preset's, and a later release's change to them reaches this provider." : null,
          "Core runs its self-test right after it is created; the result is on its page.",
        ]}
      />
    </FormShell>
  );
}

export function NewLookupProviderPage() {
  const search: NewFromPresetSearch = useSearch({ strict: false });
  const modules = useLookupModules();
  // A module core does not list is ignored; a preset it lacks is said by its view (`preset_problem`).
  const module = modules.data?.find((m) => m.id === search.module)?.id;
  const preset = React.useMemo<PresetRef | null>(() => (search.preset ? { id: search.preset, params: {} } : null), [search.preset]);
  const named = module !== undefined && preset !== null;
  const view = useDraftResolved(named ? module : undefined, preset);
  const from = React.useMemo(() => (named ? { module, preset, view: view.data } : null), [named, module, preset, view.data]);
  return (
    <div className="space-y-4">
      <PageHeader
        title="New lookup provider"
        crumbs={[{ label: "Lookup providers", to: "/lookup-providers" }, { label: "New lookup provider" }]}
        description={
          <>
            A lookup provider is an external service asked whether a name is bad. Which queries it is asked about, and when, is decided by the{" "}
            <Link to="/profiles" className="underline underline-offset-2">
              profiles
            </Link>{" "}
            that attach it.
          </>
        }
      />
      {(modules.data === undefined && !modules.error) || (named && view.isPending) ? <LoadingState rows={6} /> : <NewProviderForm from={from} modules={modules.data ?? []} unavailable={modules.data === undefined ? modules.error : null} />}
    </div>
  );
}

/** "connection setting", or how many connection settings. */
function connectionCount(n: number): string {
  return n === 1 ? "connection setting" : String(n) + " connection settings";
}

/** What a draft's preset choice makes the provider inherit from, in words. */
function inheritsWords(preset: { id: string } | null | undefined, module: LookupModule | undefined): string {
  if (!preset) return "no preset (Picket's defaults only)";
  return "the preset " + (module?.presets.find((x) => x.id === preset.id)?.title ?? preset.id);
}

/** What saving a changed preset choice does. */
function presetNote(preset: unknown): string {
  return preset
    ? "Saving makes the provider inherit from this preset: every setting not overridden follows it."
    : "Without a preset, the settings it gave are no longer inherited: where nothing is overridden, Picket's and the module's own defaults apply.";
}
