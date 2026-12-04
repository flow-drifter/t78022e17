// One lookup provider (DESIGN §3 object page): Overview (who asks it, its self-test, its state on
// core, Test now and Flush), Settings, and Activity. Creating one is a page at /new/lookup-provider.
import * as React from "react";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { useMutation } from "@tanstack/react-query";
import { RotateCcwIcon } from "lucide-react";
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
import { JsonBlock, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { errorMessage } from "@/api/errors";
import { useDeleteEntity, useEntities, useEntity, useModifyEntity } from "@/api/queries";
import type { LookupProviderDef } from "@/api/types";
import { deepEqual } from "@/lib/merge";
import { schemaDefault } from "@/lib/provenance";
import { defaultValue, type SchemaRoot } from "@/lib/schema";
import { CATEGORY, LOOKUP_TIMING, label } from "@/lib/terms";
import { ConfigRollout } from "@/features/rollout/rollout";
import { DeleteObject, useUses } from "@/features/lists/delete";
import { EditFrame, LockNote, draftLock, marked } from "@/features/lists/edit-frame";
import { useListsForm } from "@/features/lists/entity-form";
import { checkNameId } from "@/features/lists/id-field";
import { LookupActivity } from "./activity";
import { buildPreset, lookupFollowKey, profilesAsking, providerWarnings, useLookupModules, type LookupModule } from "./data";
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

function LookupImpact({ id, clear, reconnects }: { id: string; clear: boolean; /** The draft changes how the service is reached. */ reconnects: boolean }) {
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
        "Edges use the settings once they apply the change; core uses them at once and runs the self-test.",
        clear
          ? "Cached verdicts are cleared: every edge and core ask the provider again about each name."
          : reconnects && "Cached verdicts are kept: a name already checked keeps the verdict the saved connection settings gave, until that verdict expires. Tick Clear cached verdicts on save to have every name asked again.",
      ]}
    />
  );
}

/** The preset the provider was made from now builds other settings: show both, and offer to take the preset's. */
function PresetCheck({ provider, locked }: { provider: LookupProviderDef; /** Why the preset's settings cannot be taken now (the Settings hold a draft). */ locked: string | null }) {
  const preset = provider.preset as { id?: string; params?: unknown } | null | undefined;
  const save = useModifyEntity("lookup-providers");
  const action = useOutcome();
  const check = useMutation({
    mutationFn: () => buildPreset(provider.module ?? "", preset?.id ?? "", preset?.params ?? {}),
  });
  React.useEffect(() => {
    if (preset?.id) check.mutate();
    // Once per provider and preset.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [provider.id, preset?.id]);
  if (!preset?.id) return null;
  // As values: the same settings with their keys in another order are the same settings.
  const differs = check.data && !deepEqual(check.data.config, provider.config);
  if (!differs) return <OutcomeNote outcome={action.outcome} onDismiss={action.clear} />;
  return (
    <Panel
      title="The preset changed"
      description={`The preset ${preset.id} now builds other connection settings than the ones saved here. Nothing changes until you take them. Taking them keeps the cached verdicts; Flush cached verdicts on Overview has every name asked again.`}
    >
      <div className="grid gap-3 md:grid-cols-2">
        <div className="min-w-0">
          <h4 className="mb-1 text-caption font-medium text-muted-foreground">Saved</h4>
          <JsonBlock value={provider.config} className="max-h-48" />
        </div>
        <div className="min-w-0">
          <h4 className="mb-1 text-caption font-medium text-muted-foreground">The preset now</h4>
          <JsonBlock value={check.data.config} className="max-h-48" />
        </div>
      </div>
      <Button
        type="button"
        className="mt-3"
        variant="outline"
        disabled={action.busy || !!locked}
        title={locked ?? undefined}
        onClick={() =>
          void action.run(
            {
              doing: "Taking the preset's settings…",
              done: "The preset's settings were saved for this provider",
              failed: "The preset's settings were not saved",
            },
            () =>
              save.mutateAsync({
                id: provider.id ?? "",
                change: (p) => ({
                  ...p,
                  config: check.data.config as Record<string, unknown>,
                }),
              }),
          )
        }
      >
        <RotateCcwIcon /> Take the preset's settings
      </Button>
      {locked && (
        <div className="mt-3">
          <LockNote locked={locked} what="taking the preset's settings changes this provider too" />
        </div>
      )}
      <OutcomeNote outcome={action.outcome} onDismiss={action.clear} className="mt-3" />
    </Panel>
  );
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

function ProviderBody({ provider, modules }: { provider: LookupProviderDef; modules: LookupModule[] }) {
  const id = provider.id ?? "";
  // Core clears a provider's cached verdicts only when the save asks for it (#189): off unless ticked.
  const [clear, setClear] = React.useState(false);
  const api: LookupForm = useListsForm({
    kind: "lookup-providers",
    saved: provider,
    what: "Lookup provider",
    followKey: lookupFollowKey,
    labels: LOOKUP_LABELS,
    validate: validateLookup,
    flags: () => (clear ? { clear_cached_verdicts: true } : undefined),
    onSaved: () => setClear(false),
  });
  const inv = useInvestigation({ sources: ["metrics"], windowsOnly: true });
  const tabs = [
    { id: "overview", label: "Overview" },
    { id: "settings", label: marked("Settings", api) },
    { id: "activity", label: "Activity" },
  ] as const;
  const tab = useTab(tabs);
  const module = modules.find((m) => m.id === provider.module);
  const reconnects = !deepEqual(api.v.config ?? {}, provider.config ?? {});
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
        impact={<LookupImpact id={id} clear={clear} reconnects={reconnects} />}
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
            <PresetCheck provider={provider} locked={draftLock(api)} />
            <LookupBasics api={api} />
            <LookupConnection api={api} module={module} />
            <LookupBehaviour api={api} />
            <DeleteProvider provider={provider} api={api} />
          </>
        }
      >
        {tab === "activity" ? <LookupActivity provider={provider} inv={inv} /> : <LookupOverview provider={provider} warnings={providerWarnings(provider, modules)} />}
      </EditFrame>
    </div>
  );
}

export function LookupProviderPage() {
  const { providerId = "" } = useParams({ strict: false });
  const provider = useEntity("lookup-providers", providerId);
  const modules = useLookupModules();
  const p = provider.data;
  const warnings = p ? providerWarnings(p, modules.data ?? []) : [];
  return (
    <div className="mx-auto max-w-5xl space-y-4">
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
        {(saved) => <ProviderBody key={saved.id} provider={saved} modules={modules.data ?? []} />}
      </QueryView>
    </div>
  );
}

/** A preset fills the connection settings from a few parameters; what it built is saved like settings typed by hand. */
function PresetFill({ api, module, onBuilt }: { api: LookupForm; module: LookupModule; onBuilt: (preset: { id: string; params: unknown }) => void }) {
  const [presetId, setPresetId] = React.useState<string | null>(null);
  const [params, setParams] = React.useState<unknown>({});
  const filling = useOutcome();
  const preset = module.presets.find((p) => p.id === presetId);
  const schema = preset?.params_schema as SchemaRoot | undefined;
  if (module.presets.length === 0) return null;
  return (
    <FormSection title="Start from a preset" description="Optional. A preset builds the connection settings below from a few parameters. You can still change them before creating the provider.">
      <Field label="Preset">
        {(control) => (
          <IdSelect
            {...control}
            value={presetId}
            onChange={setPresetId}
            nullable
            noneLabel="No preset"
            options={module.presets.map((p) => ({
              value: p.id,
              label: p.title,
            }))}
            className="w-full sm:w-80"
          />
        )}
      </Field>
      {schema && <SchemaForm schema={schema} root={schema} value={params} onChange={setParams} idPrefix="preset" />}
      {preset && (
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={filling.busy}
          onClick={() =>
            void filling
              .run(
                {
                  doing: "Building the settings from the preset…",
                  done: "The preset filled the connection settings below",
                  failed: "The preset did not build settings",
                },
                () => buildPreset(module.id, preset.id, params),
              )
              .then((r) => {
                if (!r) return;
                api.set("config", r.config);
                if (r.category) api.set("category", r.category);
                onBuilt({ id: preset.id, params });
              })
          }
        >
          Fill the connection settings from the preset
        </Button>
      )}
      <OutcomeNote outcome={filling.outcome} onDismiss={filling.clear} />
    </FormSection>
  );
}

function NewProviderForm({ modules, unavailable }: { modules: LookupModule[]; unavailable: unknown }) {
  const navigate = useNavigate();
  const all = useEntities("lookup-providers");
  const taken = React.useMemo(() => (all.data ?? []).map((p) => p.id ?? ""), [all.data]);
  const start = React.useMemo(() => schemaDefault("LookupProviderDef") as LookupProviderDef, []);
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
  });
  const module = modules.find((m) => m.id === api.v.module);
  const f = api.field("module");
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
                      const m = modules.find((x) => x.id === v);
                      api.set("module", v ?? "");
                      api.set("config", m ? (defaultValue(m.config_schema as SchemaRoot, m.config_schema as SchemaRoot) ?? {}) : {});
                      api.set("preset", null);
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
          {module && <PresetFill key={module.id} api={api} module={module} onBuilt={(preset) => api.set("preset", preset)} />}
          {api.v.module ? <LookupConnection api={api} module={module} /> : null}
          <LookupBehaviour api={api} />
        </>,
      )}
      <ImpactNote
        title="What creating this provider does"
        lines={["No query is checked with it until a profile attaches it, to be asked before or after answering.", "Core runs its self-test right after it is created; the result is on its page."]}
      />
    </FormShell>
  );
}

export function NewLookupProviderPage() {
  const modules = useLookupModules();
  return (
    <div className="mx-auto max-w-3xl space-y-4">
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
