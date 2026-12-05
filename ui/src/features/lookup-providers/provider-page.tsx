// One lookup provider (DESIGN §3 object page): Overview (who asks it, its self-test, its state on
// core, Test now and Flush), Settings, and Activity. Creating one is a page at /new/lookup-provider.
import * as React from "react";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { ArrowRightIcon, RotateCcwIcon } from "lucide-react";
import { SchemaForm } from "@/components/schema-form/schema-form";
import { AttentionCallout } from "@/components/patterns/attention";
import { Field } from "@/components/patterns/field";
import { FormSection } from "@/components/patterns/form";
import { FormShell } from "@/components/patterns/form-shell";
import { ImpactNote, type Consumers } from "@/components/patterns/impact";
import { useInvestigation } from "@/components/patterns/investigation";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Explain, PageHeader, Panel } from "@/components/patterns/page";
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
import type { LookupProviderDef, ResolvedLayer, ResolvedView } from "@/api/types";
import { humanize } from "@/lib/format";
import { deepEqual } from "@/lib/merge";
import { schemaDefault } from "@/lib/provenance";
import { defaultValue, type SchemaRoot } from "@/lib/schema";
import { CATEGORY, LOOKUP_TIMING, label } from "@/lib/terms";
import { ConfigRollout } from "@/features/rollout/rollout";
import { DeleteObject, useUses } from "@/features/lists/delete";
import { EditFrame, LockNote, draftLock, marked } from "@/features/lists/edit-frame";
import { useListsForm, type Inherit } from "@/features/lists/entity-form";
import { checkNameId } from "@/features/lists/id-field";
import { LOOKUP_LAYERS, isPlain, keysOf, overridesOf, presetLayer, presetTitle, sameJson, under } from "@/features/lists/inherit";
import { LookupActivity } from "./activity";
import { getResolved, lookupFollowKey, profilesAsking, providerWarnings, resetConnection, useDraftResolved, useLookupModules, useResolvedProvider, type LookupModule, type Network } from "./data";
import { LookupOverview } from "./overview";
import { LOOKUP_LABELS, LookupBasics, LookupBehaviour, LookupConnection, validateLookup, type LookupForm } from "./settings";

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
        inherits && `It inherits from ${inherits} from the save on: every setting not set here follows that, now and when a release changes it.`,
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

/** One layer of the chain in words. */
function layerWords(l: ResolvedLayer, set: number): string {
  if (l.layer === "defaults") return l.revision ? `Picket ${l.revision}'s defaults` : "Picket's defaults";
  if (l.layer === "preset") return `Preset ${l.title || l.id || ""}`;
  return set === 0 ? "This provider (nothing set here)" : `This provider (${set} set here)`;
}

/**
 * Where the provider's settings come from (#12, decision record 0220): the chain of layers, what
 * is set here, why a preset it names is not applied, and Reset the connection to the preset.
 * A preset's changes in a later release reach the provider on their own, so there is nothing to
 * take from it by hand.
 */
function InheritsPanel({
  view,
  locked,
  onDetach,
  detached,
}: {
  view: ResolvedView;
  /** Why the connection cannot be reset now (the Settings hold a draft). */
  locked: string | null;
  /** Takes the preset out of the draft (it is saved with the form). */
  onDetach?: () => void;
  /** The draft names no preset any more. */
  detached?: boolean;
}) {
  const qc = useQueryClient();
  const action = useOutcome();
  const stored = (view.stored ?? {}) as { id?: unknown };
  const id = typeof stored.id === "string" ? stored.id : "";
  const set = overridesOf(view, LOOKUP_LAYERS);
  const inConnection = set.filter((p) => under(p, "config"));
  const preset = presetLayer(view);
  const title = presetTitle(view);
  // A preset core cannot apply is no layer of the chain: the reference says which it is.
  const named = presetRefOf(view.stored)?.id ?? null;
  return (
    <Panel
      title="Inherits from"
      description="Core works out what this provider runs with from these layers, a later one winning where it sets a value. A Picket release that changes a default or the preset changes every setting the provider inherits, with no save here; a setting set here keeps its value."
    >
      <ol aria-label="Where its settings come from" className="flex flex-wrap items-center gap-x-1.5 gap-y-1 text-body" data-slot="chain">
        {view.chain.map((l, i) => (
          <li key={`${l.layer}-${i}`} className="flex items-center gap-1.5">
            {i > 0 && <ArrowRightIcon className="size-3.5 text-muted-foreground" aria-label="then" />}
            <span className="rounded-md border px-2 py-0.5">{layerWords(l, set.length)}</span>
          </li>
        ))}
      </ol>
      <p className="mt-2 text-small text-muted-foreground" data-slot="set-here">
        {set.length === 0 ? "Nothing is set here: every setting is inherited." : `Set here: ${set.map(settingLabel).join(", ")}.`}
      </p>
      {view.preset_problem && (
        <AttentionCallout
          className="mt-3"
          item={{
            tone: "critical",
            title: `The preset ${title || named || ""} is not applied`,
            effect: `${view.preset_problem}. The provider runs with Picket's defaults and what is set here until the preset builds again.`,
            next: detached ? "Detached in the draft: save to run without a preset." : "Choose its parameters again, or another preset, under Preset below, or detach it.",
          }}
          actions={
            onDetach && (
              <Button type="button" variant="outline" size="sm" onClick={onDetach} disabled={detached}>
                Detach the preset
              </Button>
            )
          }
        />
      )}
      {preset && (
        <div className="mt-3 space-y-2">
          <Button
            type="button"
            variant="outline"
            disabled={action.busy || !!locked || inConnection.length === 0}
            title={locked ?? undefined}
            onClick={() =>
              void action.run(
                { doing: "Resetting the connection to the preset…", done: `The connection follows the preset ${title} again`, failed: "The connection was not reset" },
                async () => {
                  const outcome = await resetConnection(id);
                  invalidateConfig(qc, "lookup-providers");
                  return outcome;
                },
              )
            }
          >
            <RotateCcwIcon /> Reset the connection to the preset
          </Button>
          <p className="text-small text-muted-foreground">
            {inConnection.length === 0
              ? `Nothing in the connection is set here: it is the preset ${title}'s.`
              : `Saves at once: the ${connectionCount(inConnection.length)} set here go, and the preset ${title}'s apply. Verdicts already cached stay until they expire; Flush cached verdicts on Overview has every name asked again.`}
          </p>
          {locked && <LockNote locked={locked} what="resetting the connection saves this provider too" />}
        </div>
      )}
      <OutcomeNote outcome={action.outcome} onDismiss={action.clear} className="mt-3" />
    </Panel>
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
            <InheritsPanel view={view} locked={draftLock(api)} onDetach={() => api.set("preset", null)} detached={changed && preset === null} />
            <LookupBasics api={api} />
            {module && (
              <PresetChoice
                module={module}
                value={preset}
                onChange={(p) => api.set("preset", p)}
                problem={changed ? draft?.preset_problem : view.preset_problem}
                note={changed ? presetNote(preset) : null}
              />
            )}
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

/** A preset reference: its id and the parameters it is built from. */
type PresetRef = { id: string; params: unknown };

/** The preset an intent or a definition names, or null. */
function presetRefOf(v: unknown): PresetRef | null {
  const p = isPlain(v) ? v.preset : undefined;
  return isPlain(p) && typeof p.id === "string" ? { id: p.id, params: p.params ?? {} } : null;
}

/**
 * A preset the new provider inherits from (#12): only the reference is saved. Core builds its
 * connection settings and category from the parameters, as each release does; what it gives
 * shows in the settings below as "From preset …".
 */
function PresetChoice({ module, value, onChange, problem, note }: { module: LookupModule; value: PresetRef | null; onChange: (p: PresetRef | null) => void; problem: string | null | undefined; /** What choosing it changes here (a saved provider's preset changed). */ note?: string | null }) {
  const preset = module.presets.find((p) => p.id === value?.id);
  const schema = preset?.params_schema as SchemaRoot | undefined;
  if (module.presets.length === 0) return null;
  return (
    <FormSection
      title="Inherit from a preset"
      description="Optional. A preset gives the connection settings and the category from a few parameters. The provider inherits them as Picket builds them: a later release's change to the preset reaches it without a save, except where a setting is set here."
    >
      <Field label="Preset">
        {(control) => (
          <IdSelect
            {...control}
            value={value?.id ?? null}
            onChange={(id) => onChange(id ? { id, params: {} } : null)}
            nullable
            noneLabel="No preset"
            options={module.presets.map((p) => ({ value: p.id, label: p.title }))}
            className="w-full sm:w-80"
          />
        )}
      </Field>
      {schema && value && <SchemaForm schema={schema} root={schema} value={value.params} onChange={(params) => onChange({ id: value.id, params })} idPrefix="preset" />}
      {note && (
        <p className="text-small text-muted-foreground" data-slot="preset-note">
          {note}
        </p>
      )}
      {problem && (
        <p role="alert" className="text-small text-critical-foreground" data-slot="preset-problem">
          Core cannot apply this preset: {problem}
        </p>
      )}
    </FormSection>
  );
}

function NewProviderForm({ modules, unavailable }: { modules: LookupModule[]; unavailable: unknown }) {
  const navigate = useNavigate();
  const all = useEntities("lookup-providers");
  const taken = React.useMemo(() => (all.data ?? []).map((p) => p.id ?? ""), [all.data]);
  const start = React.useMemo(() => schemaDefault("LookupProviderDef") as LookupProviderDef, []);
  // The module and the preset, as core is asked what they give (`POST lookup-modules/{module}/resolve`).
  // They follow the form's values (set below), so Discard changes puts them back too.
  const [choice, setChoice] = React.useState<{ module: string; preset: PresetRef | null }>({ module: "", preset: null });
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
  const setPreset = (preset: PresetRef | null) => api.set("preset", preset);
  return (
    <FormShell form={api.form} unshown={api.unshown} label="New lookup provider" labels={api.labels} saveLabel="Create lookup provider" savingLabel="Creating…" guard={api.guard}>
      {api.held.scope(
        <>
          <LookupBasics api={api} />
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
                    onChange={(v) => {
                      api.set("module", v ?? "");
                      api.set("preset", null);
                      // Another module's settings set here mean nothing to this one.
                      api.reset("config");
                    }}
                  />
                ) : (
                  <input
                    {...control}
                    className="h-9 w-full rounded-md border bg-background px-3 font-mono text-body sm:w-80"
                    value={api.v.module ?? ""}
                    onChange={(e) => api.set("module", e.target.value)}
                    placeholder="http_json"
                    autoComplete="off"
                  />
                )
              }
            </Field>
            {unavailable ? <Explain>Core's lookup modules could not be read ({errorMessage(unavailable)}), so the module is typed and its settings are edited as JSON.</Explain> : null}
          </FormSection>
          {module && <PresetChoice key={module.id} module={module} value={choice.preset} onChange={setPreset} problem={drafted?.preset_problem} />}
          {api.v.module ? <LookupConnection api={api} module={module} /> : null}
          <LookupBehaviour api={api} />
        </>,
      )}
      <ImpactNote
        title="What creating this provider does"
        lines={[
          "No query is checked with it until a profile attaches it, to be asked before or after answering.",
          choice.preset ? "Only what is set here is saved with the preset's name: the preset's settings stay the preset's, and a later release's change to them reaches this provider." : null,
          "Core runs its self-test right after it is created; the result is on its page.",
        ]}
      />
    </FormShell>
  );
}

export function NewLookupProviderPage() {
  const modules = useLookupModules();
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
      {modules.data === undefined && !modules.error ? <LoadingState rows={6} /> : <NewProviderForm modules={modules.data ?? []} unavailable={modules.data === undefined ? modules.error : null} />}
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
    ? "Saving makes the provider inherit from this preset: every setting not set here follows it."
    : "Without a preset, the settings it gave are no longer inherited: where nothing is set here, Picket's and the module's own defaults apply.";
}
