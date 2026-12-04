// What a profile does to queries (DESIGN §11 area 2): the bundles it blocks and allows with, the
// bundles on trial, and the lookup providers it asks. Every control here edits the profile's one
// draft: nothing changes for a device until Save. Each section holds one list, so the section's
// title is the list's visible name and the field's label is kept for assistive technology.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { Field } from "@/components/patterns/field";
import { FormSection } from "@/components/patterns/form";
import { Explain } from "@/components/patterns/page";
import { SettingField } from "@/components/patterns/setting-field";
import { ModeBadge, StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useBundleStatuses, useEntities } from "@/api/queries";
import type { BundleDef, LookupProviderDef } from "@/api/types";
import { formatNumber, formatTime } from "@/lib/format";
import { CATEGORY, LOOKUP_TIMING, label, term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { CHANGES_READ, trialCount, useNewestChanges, useTrialCounts } from "./data";
import { awaitingFirstBuild, effectiveScope, enforceTrial, trialChoices, trialCoverage, trialStart, type Attachment, type LookupTiming } from "./model";
import { OrderedIdList, type ListChoice } from "./ordered-list";
import type { ProfileFormApi } from "./profile-form";

/** A bundle in a list: its id as a link to it, its name, and what is staged for it. */
function BundleRow({ id, bundles, children }: { id: string; bundles: BundleDef[] | undefined; children?: React.ReactNode }) {
  const b = bundles?.find((x) => x.id === id);
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
      <Link to="/bundles/$bundleId" params={{ bundleId: id }} className="font-mono text-small break-all underline underline-offset-2">
        {escapeControl(id)}
      </Link>
      {b?.name && b.name !== id && (
        <span className="text-small text-muted-foreground">
          <SafeText>{b.name}</SafeText>
        </span>
      )}
      {bundles && !b && <StatusText tone="critical">This bundle no longer exists</StatusText>}
      {children}
    </span>
  );
}

/** A block bundle that can have a part on disk: a lookup scope cannot name it (edge.md §10). */
const coldCapable = (b: BundleDef) => (b.purpose ?? "block") === "block" && (b.feeds ?? []).some((f) => f.tier === "cold" || (f.tier === "auto" && b.hot_max_mib !== null && b.hot_max_mib !== undefined));

function scopeWords(a: Attachment, provider: LookupProviderDef | undefined): string {
  const s = effectiveScope(a, provider);
  if (!s) return "Its provider was not found, so which names it is asked about is not known.";
  const types = s.qtypes.length ? `${s.qtypes.map(escapeControl).join(", ")} queries` : "queries";
  const only = s.onlyIn.length ? `, only for names in ${s.onlyIn.map((l) => l.map(escapeControl).join(" or ")).join(", and in ")}` : ", for every name";
  const skips = s.skips.length ? `, except names in ${s.skips.map(escapeControl).join(", ")}` : "";
  return `Asked about ${types}${only}${skips}.`;
}

/** One attached lookup provider: when it is asked, whether that can block, and which names it is asked about. */
function AttachmentRow({ a, provider, bundles, trials, onChange }: { a: Attachment; provider: LookupProviderDef | undefined; bundles: BundleDef[]; trials: string[]; onChange: (next: Attachment) => void }) {
  const timing = term(LOOKUP_TIMING, a.timing);
  const scopeChoices: ListChoice[] = bundles
    .filter((b) => b.purpose !== "reference")
    .map((b) => ({
      value: b.id ?? "",
      blocked: coldCapable(b) ? "can have a part on disk, which a lookup scope cannot use" : a.timing === "before_answer" && trials.includes(b.id ?? "") ? "on trial in this profile, so no edge has it" : null,
    }));
  return (
    <div className="space-y-1.5 py-0.5" data-slot="attachment">
      <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
        <Link to="/lookup-providers/$providerId" params={{ providerId: a.provider }} className="font-mono text-small break-all underline underline-offset-2">
          {escapeControl(a.provider)}
        </Link>
        {provider?.name && provider.name !== a.provider && (
          <span className="text-small text-muted-foreground">
            <SafeText>{provider.name}</SafeText>
          </span>
        )}
        {provider && <span className="text-small text-muted-foreground">{label(CATEGORY, provider.category ?? "security")}</span>}
        <ModeBadge mode={a.timing === "before_answer" ? "enforcing" : "observing"} />
      </span>
      <Select value={a.timing} onValueChange={(m) => onChange({ ...a, timing: m as LookupTiming })}>
        <SelectTrigger size="sm" aria-label={`When ${escapeControl(a.provider)} is asked`} className="w-full max-w-xs">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="before_answer">{LOOKUP_TIMING.before_answer.label}: can block</SelectItem>
          <SelectItem value="after_answer">{LOOKUP_TIMING.after_answer.label}: alerts only</SelectItem>
        </SelectContent>
      </Select>
      <p className="text-small text-muted-foreground">
        {timing.help} {scopeWords(a, provider)}
      </p>
      <details className="text-small">
        <summary className="cursor-pointer text-muted-foreground underline-offset-2 hover:underline">Narrow which names it is asked about, for this profile</summary>
        <div className="mt-2 grid gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <p className="font-medium">Only names in</p>
            <OrderedIdList
              label={`Only names in, for ${a.provider}`}
              ordered={false}
              value={a.include_bundles}
              onChange={(x) => onChange({ ...a, include_bundles: x })}
              choices={scopeChoices}
              addLabel="Add a bundle"
              empty="No limit here: the provider's own scope applies."
            />
          </div>
          <div className="space-y-1">
            <p className="font-medium">Skip names in</p>
            <OrderedIdList
              label={`Skip names in, for ${a.provider}`}
              ordered={false}
              value={a.exclude_bundles}
              onChange={(x) => onChange({ ...a, exclude_bundles: x })}
              choices={scopeChoices}
              addLabel="Add a bundle"
              empty="Nothing more is skipped here."
            />
          </div>
        </div>
      </details>
    </div>
  );
}

/** What a row of the trial list says about its trial: when it began and what it has counted. */
function TrialStatus({ profileId, bundle, staged }: { profileId: string; bundle: string; staged: boolean }) {
  const statuses = useBundleStatuses();
  const counts = useTrialCounts("24h", "all", !staged);
  const changes = useNewestChanges(profileId, !staged);
  if (staged) return <p className="text-small text-muted-foreground">Starts when the profile is saved. Queries from before then are not checked.</p>;
  const start = changes.data ? trialStart(changes.data.items, profileId, bundle, !changes.data.next_cursor) : null;
  const since = start === null ? (changes.error ? "Start not known (the change journal could not be read)" : "Reading when it started…") : start.known ? `On trial since ${formatTime(start.at)}` : `Start not known (it is not among the profile's last ${CHANGES_READ} recorded changes)`;
  if (awaitingFirstBuild(bundle, statuses.data))
    return (
      <p className="text-small text-muted-foreground">
        {since}. <span className="text-attention-foreground">Waiting for the bundle&apos;s first build: nothing is checked against it until it has one.</span>
      </p>
    );
  const n = trialCount(counts.data?.series, profileId, bundle);
  const figure = n === null ? (counts.error ? "What it would have blocked could not be read" : "Reading what it would have blocked…") : n === 0 ? "Nothing counted that it would have blocked in the last 24 hours" : `Would have blocked ${formatNumber(n)} ${n === 1 ? "query" : "queries"} in the last 24 hours`;
  return (
    <p className="text-small text-muted-foreground">
      {since}. {figure}.
    </p>
  );
}

export function ProtectionFields({ api }: { api: ProfileFormApi }) {
  const bundles = useEntities("bundles");
  const providers = useEntities("lookup-providers");
  const { v, savedValues, creating } = api;
  const profileId = api.saved?.id ?? "";
  if (api.validator)
    return (
      <FormSection title="No filtering, by design">
        <Explain>
          This is the profile Picket&apos;s DNSSEC audit resolves through. It has to see answers as the upstream gives them, so it has no block or allow bundles, no trials, no lookup providers and no forward zones, and core refuses a save
          that adds one.
        </Explain>
      </FormSection>
    );
  const all = bundles.data ?? [];
  const blockChoices: ListChoice[] = all.filter((b) => (b.purpose ?? "block") === "block").map((b) => ({ value: b.id ?? "", blocked: v.trial_bundles.includes(b.id ?? "") ? "on trial here: use Enforce" : null }));
  const allowChoices: ListChoice[] = all.filter((b) => b.purpose === "allow").map((b) => ({ value: b.id ?? "" }));
  const trials: ListChoice[] = trialChoices(v, all, providers.data ?? []).map((c) => ({ value: c.bundle.id ?? "", blocked: c.blocked }));
  const attachments = new Map(v.lookup_providers.map((a) => [a.provider, a]));
  const coverage = v.trial_bundles.length > 0 && v.query_log !== "all" ? trialCoverage(v.query_log).text : null;
  const anySync = v.lookup_providers.some((a) => a.timing === "before_answer");
  const blocksNothing = v.block.length === 0 && !anySync;
  return (
    <>
      <FormSection
        title="Block bundles"
        description="Names and addresses in these bundles are blocked for every device that gets this profile."
        errors={api.errorsIn("block")}
        warning={blocksNothing ? "With no block bundle and no lookup asked before answering, this profile blocks nothing." : null}
      >
        <Field
          label={<span className="sr-only">Block bundles</span>}
          help="Checked in this order after the allow bundles. The first that blocks or rewrites a name decides the reply, so the order matters only for names several bundles match."
          {...api.field("block")}
        >
          {(control) => (
            <OrderedIdList
              {...control}
              label="Block bundles"
              value={v.block}
              onChange={(x) => api.set("block", x)}
              choices={blockChoices}
              addLabel="Add a block bundle"
              empty="No block bundle."
              renderItem={(id) => (
                <BundleRow id={id} bundles={bundles.data}>
                  {!creating && !savedValues.block.includes(id) && <StatusText tone="attention">{savedValues.trial_bundles.includes(id) ? "Will block after Save (enforced from its trial)" : "Will block after Save"}</StatusText>}
                </BundleRow>
              )}
            />
          )}
        </Field>
      </FormSection>

      <FormSection
        title="Bundles on trial"
        description="A trial observes: core counts the queries a block bundle would have blocked for this profile, and no reply changes. Enforce it when the result looks right."
        errors={api.errorsIn("trial")}
        warning={coverage}
      >
        <Field
          label={<span className="sr-only">Bundles on trial</span>}
          help="A trial counts from when it starts; it does not look back. A bundle here is never sent to an edge for this profile."
          {...api.field("trial_bundles")}
          after={
            <Explain>
              A bundle&apos;s list safety check findings show entries that are also on a reference list of well-known names. They need no traffic: read them before a trial starts and again before enforcing.
            </Explain>
          }
        >
          {(control) => (
            <OrderedIdList
              {...control}
              label="Bundles on trial"
              ordered={false}
              value={v.trial_bundles}
              onChange={(x) => api.set("trial_bundles", x)}
              choices={trials}
              addLabel="Start a trial of a block bundle"
              empty="No bundle is on trial."
              removeLabel={(id) => `Stop trial of ${escapeControl(id)}`}
              removeText="Stop trial"
              renderItem={(id) => {
                const staged = creating || !savedValues.trial_bundles.includes(id);
                return (
                  <div className="space-y-0.5 py-0.5">
                    <BundleRow id={id} bundles={bundles.data}>
                      <ModeBadge mode="observing" />
                    </BundleRow>
                    <TrialStatus profileId={profileId} bundle={id} staged={staged} />
                    <p className="flex flex-wrap gap-x-3 text-small">
                      {!staged && (
                        <Link to="/profiles/$profileId/trials/$bundleId" params={{ profileId, bundleId: id }} className="underline underline-offset-2">
                          Trial results
                        </Link>
                      )}
                      <Link to="/bundles/$bundleId" params={{ bundleId: id }} search={{ tab: "findings" }} className="underline underline-offset-2">
                        List safety check findings
                      </Link>
                    </p>
                  </div>
                );
              }}
              actions={(id) => (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  aria-label={`Enforce ${escapeControl(id)}`}
                  data-list-action="enforce"
                  onClick={() => {
                    const next = enforceTrial({ block: v.block, trial_bundles: v.trial_bundles }, id);
                    if (!next) return;
                    api.set("trial_bundles", next.trial_bundles);
                    api.set("block", next.block);
                  }}
                >
                  Enforce
                </Button>
              )}
            />
          )}
        </Field>
      </FormSection>

      <FormSection title="Allow bundles" description="Names in these bundles are answered even when a block bundle lists them." errors={api.errorsIn("allow")}>
        <Field label={<span className="sr-only">Allow bundles</span>} help="Checked before the block bundles. Any of them that matches a name allows it, so their order changes no reply." {...api.field("allow")}>
          {(control) => (
            <OrderedIdList
              {...control}
              label="Allow bundles"
              value={v.allow}
              onChange={(x) => api.set("allow", x)}
              choices={allowChoices}
              addLabel="Add an allow bundle"
              empty="No allow bundle."
              renderItem={(id) => (
                <BundleRow id={id} bundles={bundles.data}>
                  {!creating && !savedValues.allow.includes(id) && <StatusText tone="attention">Will allow after Save</StatusText>}
                </BundleRow>
              )}
            />
          )}
        </Field>
      </FormSection>

      <FormSection
        title="Lookup providers"
        description="A lookup provider is asked about a name while the device waits, or afterwards. Asked before answering it can block; asked after answering it can only raise an alert."
        errors={api.errorsIn("lookups")}
      >
        <Field label={<span className="sr-only">Lookup providers</span>} help="Asked in this order. Each row says when it is asked, whether that can change a reply, and which names it is asked about." {...api.field("lookup_providers")}>
          {(control) => (
            <OrderedIdList
              {...control}
              label="Lookup providers"
              value={v.lookup_providers.map((a) => a.provider)}
              onChange={(ids) => api.set("lookup_providers", ids.map((id): Attachment => attachments.get(id) ?? { provider: id, timing: "before_answer", include_bundles: [], exclude_bundles: [] }))}
              choices={(providers.data ?? []).map((p) => ({ value: p.id ?? "", label: p.name && p.name !== p.id ? `${p.id} (${p.name})` : p.id }))}
              addLabel="Attach a lookup provider"
              empty="No lookup provider is asked for this profile."
              renderItem={(id) => {
                const a = attachments.get(id);
                if (!a) return null;
                return (
                  <AttachmentRow
                    a={a}
                    provider={providers.data?.find((p) => p.id === id)}
                    bundles={all}
                    trials={v.trial_bundles}
                    onChange={(next) => api.set("lookup_providers", v.lookup_providers.map((x) => (x.provider === id ? next : x)))}
                  />
                );
              }}
            />
          )}
        </Field>
        {api.shown("before_answer_budget_ms") && (
          <SettingField
            label="Lookup time budget"
            help="The longest an edge waits, in milliseconds, for the lookups asked before answering one query. When it runs out the edge answers without the missing verdicts. Each provider also has its own time limit."
            {...api.field("before_answer_budget_ms")}
            provenance={api.prov("before_answer_budget_ms")}
            onReset={() => api.reset("before_answer_budget_ms")}
          >
            {(control) => (
              <Input
                {...control}
                type="number"
                inputMode="numeric"
                min={1}
                max={10000}
                className="max-w-32"
                value={v.before_answer_budget_ms ?? ""}
                onChange={(e) => api.set("before_answer_budget_ms", e.target.value === "" ? null : Number(e.target.value))}
              />
            )}
          </SettingField>
        )}
      </FormSection>
    </>
  );
}
