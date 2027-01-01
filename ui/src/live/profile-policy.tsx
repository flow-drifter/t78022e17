import { useMemo } from "react";
import type {
  BundleDef,
  EdgeView,
  LookupProviderDef,
  ProxyDef,
  UpstreamDef,
  UpstreamGroupDef,
} from "@/api/types";
import { nameIn } from "./entity-name";
import { Field } from "./field";
import { FieldError } from "./field-error";
import { OrderedRow, useOrderedRows } from "./ordered-row";
import { lookupProviderRouteProblem } from "./dns-groups";
import {
  MAX_TRIAL_BUNDLES,
  isSet,
  moved,
  profileBlockedWarnings,
  profileWarnings,
  syncScopesNaming,
  trialCoverage,
  type Attachment,
  type LookupTiming,
  type ProfileValues,
} from "@/features/profiles/model";
import { hasOwnLookupForm } from "@/lib/plugins";
import {
  BLOCK_RESPONSE,
  CATEGORY,
  LOOKUP_TIMING,
  PRIVATE_REVERSE,
  QUERY_LOG,
  RESPONSE_CHECKS,
  label as termLabel,
  options as termOptions,
} from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  Choice,
  InheritedField,
  Note,
  Section,
  SettingInput,
  SettingLabel,
  Toggle,
  MultiChoice,
} from "../../console/primitives";
import type { Go } from "../../console/routes";
import { ReadErrorNote } from "./read-note";
import { formatAllowDurationCompact, longestAllowOptions, parseProfileTemporaryAllowPolicy } from "./temporary-allow";

export interface ResourceReadState {
  pending: boolean;
  fetching: boolean;
  hasData: boolean;
  error: unknown;
  onRetry: () => void;
}

export function isResourceConfirmed(status: ResourceReadState | undefined): boolean {
  if (!status) return true;
  return status.hasData && !status.pending && !status.error;
}

export function ResourceReadNote({
  label,
  status,
}: Readonly<{
  label: string;
  status: ResourceReadState | undefined;
}>) {
  if (!status) return null;
  if (status.pending && !status.hasData) {
    // The ids already show in the controls below, so a visible line would only move them.
    return <output className="sr">Loading {label}…</output>;
  }
  if (status.error && !status.hasData) {
    return (
      <ReadErrorNote
        title={`Could not load ${label}`}
        error={status.error}
        inCard
        retrying={status.fetching}
        onRetry={status.onRetry}
      />
    );
  }
  if (status.error && status.hasData) {
    return (
      <ReadErrorNote
        title={`Could not refresh ${label}`}
        prefix={`Showing last loaded ${label}. `}
        error={status.error}
        retrying={status.fetching}
        onRetry={status.onRetry}
      />
    );
  }
  return null;
}

const FEED_CATEGORY_IDS = ["security", "privacy", "mixed"] as const;

function asChoiceOptions(terms: Parameters<typeof termOptions>[0]) {
  return termOptions(terms).map((opt) => ({ value: opt.value, label: opt.label }));
}

export function BundleChoice({
  label,
  selected,
  available,
  byId,
  confirmed,
  empty,
  edited,
  unavailable,
  onChange,
}: Readonly<{
  label: string;
  selected: readonly string[];
  available: readonly BundleDef[];
  byId: ReadonlyMap<string, BundleDef>;
  confirmed: boolean;
  empty: string;
  edited?: boolean;
  unavailable: (id: string) => string | undefined;
  onChange: (next: string[]) => void;
}>) {
  const options = available.map((bundle) => ({
    value: bundle.id ?? "",
    label: escapeControl(bundle.name || bundle.id || "") + (bundle.trial_profile ? " · Generated trial" : ""),
  }));
  // A saved selection can outlive the catalogue entry. Keep it removable even while reads fail.
  const listed = new Set(options.map((opt) => opt.value));
  for (const id of selected) {
    if (listed.has(id)) continue;
    listed.add(id);
    const name = escapeControl(byId.get(id)?.name || id);
    options.push({ value: id, label: confirmed ? name + " · Unavailable" : name });
  }
  if (!options.length) return confirmed ? <p>{empty}</p> : null;
  return <MultiChoice noun="bundles" label={label} options={options} value={selected} edited={edited} unavailable={unavailable} onChange={onChange} />;
}

export function OrderedBundleField({
  legend,
  help,
  selected,
  bundles,
  bundlesStatus,
  blockedIds = [],
  blockedNote,
  fieldError,
  onChange,
}: Readonly<{
  legend: string;
  help: string;
  selected: readonly string[];
  bundles: readonly BundleDef[];
  bundlesStatus?: ResourceReadState;
  blockedIds?: readonly string[];
  blockedNote?: string;
  fieldError?: string;
  onChange: (next: string[]) => void;
}>) {
  const byId = useMemo(() => new Map(bundles.map((b) => [b.id ?? "", b])), [bundles]);
  const visibleBundles = useMemo(
    () =>
      bundles.filter((b) => {
        const bid = b.id ?? "";
        return Boolean(bid) && (!b.trial_profile || selected.includes(bid));
      }),
    [bundles, selected],
  );
  const blockedSet = useMemo(() => new Set(blockedIds), [blockedIds]);
  const { listRef, keepFocus } = useOrderedRows<HTMLDivElement>();
  const confirmed = isResourceConfirmed(bundlesStatus);

  return (
    <fieldset className="field">
      <legend>
        <SettingLabel label={legend} help={help} />
      </legend>
      <ResourceReadNote label={legend.toLowerCase()} status={bundlesStatus} />
      <BundleChoice
        label={legend}
        selected={selected}
        available={visibleBundles}
        byId={byId}
        confirmed={confirmed}
        empty={`No ${legend.toLowerCase()} configured.`}
        unavailable={(id) => !selected.includes(id) && blockedSet.has(id) ? blockedNote : undefined}
        onChange={onChange}
      />
      {selected.length > 1 && (
        <div ref={listRef} className="field" aria-label={`${legend} order`}>
          <small>Evaluation order (first match wins)</small>
          {selected.map((bid, idx) => (
            <OrderedRow
              key={bid}
              name={byId.get(bid)?.name || bid}
              position={idx + 1}
              index={idx}
              total={selected.length}
              keepFocus={keepFocus}
              onMove={(step) => onChange(moved([...selected], idx, step))}
            />
          ))}
        </div>
      )}
      <FieldError message={fieldError} />
    </fieldset>
  );
}

export interface DuplicateTrialsSource {
  id: string;
  name: string;
  trialBundles: readonly string[];
}

function DuplicateTrialsNotice({
  source,
  byId,
}: Readonly<{
  source: DuplicateTrialsSource;
  byId: ReadonlyMap<string, BundleDef>;
}>) {
  if (source.trialBundles.length === 0) return null;
  const regular: string[] = [];
  const generated: string[] = [];
  for (const bid of source.trialBundles) {
    const b = byId.get(bid);
    const label = escapeControl(b?.name || bid);
    if (b?.trial_profile) generated.push(label);
    else regular.push(label);
  }
  return (
    <Note title="Active trials are not copied automatically">
      <p>
        {escapeControl(source.name || source.id)} currently trials{" "}
        {source.trialBundles.length === 1 ? "1 bundle" : `${source.trialBundles.length} bundles`}. Trials collect
        matching queries from gateways even when ordinary query logging is restricted, so this duplicate starts
        with no trials selected.
      </p>
      {regular.length > 0 && (
        <p>
          Existing block {regular.length === 1 ? "bundle" : "bundles"} from source: {regular.join(", ")}. Select{" "}
          {regular.length === 1 ? "it" : "them"} below to opt in explicitly.
        </p>
      )}
      {generated.length > 0 && (
        <p>
          Generated single-feed {generated.length === 1 ? "trial" : "trials"} owned by source: {generated.join(", ")}.
          These stay tied to the source profile and cannot be copied; start a new single-feed trial from Feeds if
          needed.
        </p>
      )}
    </Note>
  );
}

function trialDisableReason(
  bid: string,
  checked: boolean,
  values: ProfileValues,
  providers: readonly LookupProviderDef[],
): string | null {
  if (checked) return null;
  if (values.block.includes(bid)) return "Blocks for this profile";
  const scopes = syncScopesNaming(bid, values, providers);
  if (scopes.length > 0) {
    return `In scope of before-answering lookup ${scopes.map((id) => escapeControl(nameIn(providers, id))).join(", ")}`;
  }
  if (values.trial_bundles.length >= MAX_TRIAL_BUNDLES) {
    return `Trial limit reached (${MAX_TRIAL_BUNDLES})`;
  }
  return null;
}

export function ProfileTrialBundlesField({
  profileId,
  values,
  bundles,
  bundlesStatus,
  providers,
  duplicateSource,
  fieldError,
  onChange,
}: Readonly<{
  profileId?: string;
  values: ProfileValues;
  bundles: readonly BundleDef[];
  bundlesStatus?: ResourceReadState;
  providers: readonly LookupProviderDef[];
  duplicateSource?: DuplicateTrialsSource;
  fieldError?: string;
  onChange: (next: string[]) => void;
}>) {
  const byId = useMemo(() => new Map(bundles.map((b) => [b.id ?? "", b])), [bundles]);
  const selected = values.trial_bundles;
  const available = bundles.filter((b) =>
    b.id && (b.trial_profile ? selected.includes(b.id) : (b.purpose ?? "block") === "block"),
  );
  const confirmed = isResourceConfirmed(bundlesStatus);

  return (
    <fieldset className="field">
      <legend>
        <SettingLabel
          label="Trial bundles"
          help="Observe what existing block bundles would block without changing DNS replies. Active trials collect matching queries from gateways even when ordinary query logging is restricted."
        />
      </legend>
      {duplicateSource && <DuplicateTrialsNotice source={duplicateSource} byId={byId} />}
      <ResourceReadNote label="trial bundles" status={bundlesStatus} />
      <BundleChoice
        label="Trial bundles"
        available={available}
        byId={byId}
        selected={selected}
        confirmed={confirmed}
        empty="No block bundles available to trial."
        unavailable={(id) => {
          if (profileId && byId.get(id)?.trial_profile === profileId) return "Use Enforce or Stop on Overview";
          return trialDisableReason(id, selected.includes(id), values, providers) ?? undefined;
        }}
        onChange={onChange}
      />
      {selected.length > 0 && values.query_log !== "all" && (
        <small>{trialCoverage(values.query_log).text}</small>
      )}
      <FieldError message={fieldError} />
    </fieldset>
  );
}

function LookupAttachmentRow({
  attachment,
  provider,
  isPlugin,
  isUnavailable,
  routeProblem,
  onUpdate,
}: Readonly<{
  attachment: Attachment;
  provider: LookupProviderDef | undefined;
  /** Its module is a plugin, which can only be asked after answering. */
  isPlugin: boolean;
  isUnavailable: boolean;
  routeProblem?: string | null;
  onUpdate: (next: Attachment) => void;
}>) {
  const displayName = provider?.name || attachment.provider;
  const timingOptions = useMemo(
    () => asChoiceOptions(LOOKUP_TIMING).filter((o) => !isPlugin || o.value === "after_answer" || o.value === attachment.timing),
    [isPlugin, attachment.timing],
  );

  return (
    <div className="live-subcard">
      <strong>
        {escapeControl(displayName)}
        {isUnavailable && <small> · Unavailable</small>}
      </strong>
      <Field label="Phase">
        <Choice
          label={`Phase for ${displayName}`}
          value={attachment.timing}
          options={timingOptions}
          onChange={(nextTiming) => onUpdate({ ...attachment, timing: nextTiming as LookupTiming })}
        />
        {LOOKUP_TIMING[attachment.timing].help && <small>{LOOKUP_TIMING[attachment.timing].help}</small>}
        {isPlugin && <small>It uses a plugin. Plugins run beside Core and not on the gateway, so it can only be asked after answering.</small>}
      </Field>
      {routeProblem && (
        <Note severity="warning" title="Route unavailable for this timing">
          <p>{routeProblem}</p>
        </Note>
      )}
    </div>
  );
}

/** A sentence about a limit, and the way to be rid of it. */
type OwnLimit = { key: string; text: string; remove: () => void };

/**
 * What the profile itself limits about its lookups. Limits are set at the provider; those that a profile has from
 * an earlier version or the API still count, and can only be removed here.
 */
function OwnLookupLimits({ limits }: Readonly<{ limits: readonly OwnLimit[] }>) {
  if (limits.length === 0) return null;
  return (
    <Note title="Limits of this profile">
      <p>They count here beside those that each lookup provider has in its own settings.</p>
      <ul className="own-limits">
        {limits.map(({ key, text, remove }) => (
          <li key={key}>
            <span>{text}</span>
            <button type="button" className="text-link" aria-label={`Remove: ${text}`} onClick={remove}>
              Remove
            </button>
          </li>
        ))}
      </ul>
    </Note>
  );
}

export function ProfileLookupProvidersField({
  values,
  savedAttachments,
  providers,
  providersStatus,
  groups,
  upstreams,
  proxies,
  edges,
  bundles,
  fieldErrors,
  onChangeAttachments,
  onResetBudget,
  go,
}: Readonly<{
  values: ProfileValues;
  savedAttachments?: readonly Attachment[];
  providers: readonly LookupProviderDef[];
  providersStatus: ResourceReadState;
  groups?: readonly UpstreamGroupDef[];
  upstreams?: readonly UpstreamDef[];
  proxies?: readonly ProxyDef[];
  edges?: readonly EdgeView[];
  bundles: readonly BundleDef[];
  fieldErrors: Record<string, string>;
  onChangeAttachments: (next: Attachment[]) => void;
  onResetBudget: () => void;
  go: Go;
}>) {
  const providersConfirmed = isResourceConfirmed(providersStatus);
  const byId = useMemo(() => new Map(providers.map((p) => [p.id ?? "", p])), [providers]);
  const isPlugin = (id: string) => {
    const provider = byId.get(id);
    return provider !== undefined && !hasOwnLookupForm(provider.module);
  };
  const savedByProvider = useMemo(
    () => new Map((savedAttachments ?? []).map((a) => [a.provider, a])),
    [savedAttachments],
  );
  // A saved provider that is gone stays listed, so that it can be removed.
  const providerOptions = useMemo(
    () => [
      ...providers.flatMap((p) => (p.id ? [{ value: p.id, label: escapeControl(p.name || p.id), search: `${p.name} ${p.id}` }] : [])),
      ...values.lookup_providers
        .filter((a) => !byId.has(a.provider))
        .map((a) => ({ value: a.provider, label: escapeControl(a.provider) + (providersConfirmed ? " (unavailable)" : "") })),
    ],
    [providers, values.lookup_providers, byId, providersConfirmed],
  );

  function change(provider: string, patch: Partial<Attachment>) {
    onChangeAttachments(values.lookup_providers.map((a) => (a.provider === provider ? { ...a, ...patch } : a)));
  }
  const limits = values.lookup_providers.flatMap((a): OwnLimit[] => {
    const name = escapeControl(byId.get(a.provider)?.name || a.provider);
    const names = (ids: readonly string[]) => ids.map((id) => escapeControl(nameIn(bundles, id))).join(", ");
    return [
      ...(a.include_bundles.length > 0
        ? [{ key: `${a.provider}:include`, text: `${name} checks only names in ${names(a.include_bundles)}.`, remove: () => change(a.provider, { include_bundles: [] }) }]
        : []),
      ...(a.exclude_bundles.length > 0
        ? [{ key: `${a.provider}:exclude`, text: `${name} skips names in ${names(a.exclude_bundles)}.`, remove: () => change(a.provider, { exclude_bundles: [] }) }]
        : []),
    ];
  });
  if (isSet("before_answer_budget_ms", values)) {
    limits.push({
      key: "budget",
      text: `A query waits at most ${values.before_answer_budget_ms ?? 0} ms for all providers asked before answering.`,
      remove: onResetBudget,
    });
  }

  const lookupError =
    fieldErrors.lookup_providers ||
    fieldErrors["lookup_providers.include_bundles"] ||
    fieldErrors["lookup_providers.exclude_bundles"] ||
    fieldErrors.before_answer_budget_ms;

  return (
    <fieldset className="field">
      <legend>
        <SettingLabel
          label="Lookup providers"
          help="All are asked at the same time. Those asked before answering run on the gateway and can block. How long a query waits, and which names are checked, is set at each provider. Those asked after answering run on Core and only raise alerts."
        />
      </legend>
      <ResourceReadNote label="lookup providers" status={providersStatus} />
      {providersConfirmed && providers.length === 0 && values.lookup_providers.length === 0 && (
        <p>
          No lookup providers configured.{" "}
          <a className="text-link" {...go.link("lookups")}>
            Manage lookup providers
          </a>
        </p>
      )}
      {providerOptions.length > 0 && (
        <MultiChoice
          label="Lookup providers"
          noun="lookup providers"
          options={providerOptions}
          value={values.lookup_providers.map((a) => a.provider)}
          onChange={(ids) =>
            onChangeAttachments(
              ids.map(
                (id) =>
                  values.lookup_providers.find((a) => a.provider === id) ??
                  savedByProvider.get(id) ?? {
                    provider: id,
                    timing: isPlugin(id) ? "after_answer" : "before_answer",
                    include_bundles: [],
                    exclude_bundles: [],
                  },
              ),
            )
          }
        />
      )}
      {values.lookup_providers.map((attachment, idx) => {
        const provider = byId.get(attachment.provider);
        const isUnavailable = providersConfirmed && !provider;
        const routeProblem =
          provider && groups && upstreams && proxies && edges
            ? lookupProviderRouteProblem(provider, {
                groups,
                upstreams,
                proxies,
                edges,
                timing: attachment.timing,
              })
            : null;
        return (
          <LookupAttachmentRow
            key={attachment.provider}
            attachment={attachment}
            provider={provider}
            isPlugin={isPlugin(attachment.provider)}
            isUnavailable={isUnavailable}
            routeProblem={routeProblem}
            onUpdate={(next) =>
              onChangeAttachments(values.lookup_providers.map((item, i) => (i === idx ? next : item)))
            }
          />
        );
      })}
      <OwnLookupLimits limits={limits} />
      <FieldError message={lookupError} />
    </fieldset>
  );
}

function TrafficAlertsLookupField({
  values,
  providers,
  providersStatus,
  fieldError,
  onEdit,
  onReset,
}: Readonly<{
  values: ProfileValues;
  providers: readonly LookupProviderDef[];
  providersStatus?: ResourceReadState;
  fieldError?: string;
  onEdit: (next: string[] | null) => void;
  onReset: () => void;
}>) {
  const selected = values.traffic_alerts.lookup_providers;
  const mode = selected === null ? "all_security" : "specific";
  const byId = useMemo(() => new Map(providers.map((p) => [p.id ?? "", p])), [providers]);
  const missingSelected = useMemo(
    () => (selected ?? []).filter((id) => !byId.has(id)),
    [selected, byId],
  );
  const confirmed = isResourceConfirmed(providersStatus);

  return (
    <InheritedField
      label="Lookup providers that alert"
      help="Choose which lookup provider block verdicts raise traffic alerts. The default includes every security provider, including ones added later."
      baseline="All security lookup providers"
      reset={isSet("traffic_alerts.lookup_providers", values) ? onReset : undefined}
    >
      <Choice
        label="Lookup alert scope"
        value={mode}
        options={[
          { value: "all_security", label: "All security lookup providers" },
          { value: "specific", label: "Selected lookup providers" },
        ]}
        onChange={(nextMode) => {
          if (nextMode === "all_security") {
            onEdit(null);
            return;
          }
          const securityIds = providers
            .filter((p) => p.category === "security" && Boolean(p.id))
            .map((p) => p.id ?? "");
          onEdit(securityIds);
        }}
      />
      {selected !== null && (
        <div className="field">
          <ResourceReadNote label="lookup providers" status={providersStatus} />
          <MultiChoice
            label="Alert for lookup providers"
            noun="lookup providers"
            value={selected}
            onChange={onEdit}
            options={[
              ...providers.flatMap((p) => p.id ? [{
                value: p.id,
                label: escapeControl(p.name || p.id),
                search: `${p.name} ${p.id}`,
                detail: p.category && <small>{termLabel(CATEGORY, p.category)}</small>,
              }] : []),
              ...missingSelected.map((pid) => ({
                value: pid,
                label: `${escapeControl(pid)}${confirmed ? " (unavailable)" : ""}`,
              })),
            ]}
          />
          {selected.length === 0 && <small>No lookup providers will raise traffic alerts.</small>}
        </div>
      )}
      <FieldError message={fieldError} />
    </InheritedField>
  );
}

function TemporaryAllowsPolicyField({
  values,
  defaults,
  fieldError,
  onEdit,
  onToggle,
}: Readonly<{
  values: ProfileValues;
  defaults: ProfileValues;
  fieldError: string | undefined;
  onEdit: (path: string, next: unknown) => void;
  onToggle: (enabled: boolean) => void;
}>) {
  const allowPolicy = parseProfileTemporaryAllowPolicy(values.temporary_allows);
  const defaultPolicy = parseProfileTemporaryAllowPolicy(defaults.temporary_allows);
  const hasOverride =
    isSet("temporary_allows.self_service", values) ||
    isSet("temporary_allows.ips", values) ||
    isSet("temporary_allows.max_duration", values);
  return (
    <InheritedField
      inline
      label="Temporary allows"
      help="Lets devices on this profile ask for a temporary exception when a name is blocked."
      baseline={defaultPolicy.enabled ? "On" : "Off"}
      reset={hasOverride ? () => onToggle(false) : undefined}
    >
      <Toggle inline label="Temporary allows" value={allowPolicy.enabled} onChange={onToggle} />
      {allowPolicy.enabled && (
        <>
          <Field label="Longest allow" help="The longest time a device can ask for. Temporary allows end by themselves.">
            <Choice
              label="Longest allow"
              value={String(allowPolicy.maxDurationS)}
              options={longestAllowOptions(allowPolicy.maxDurationS)}
              onChange={(next) => onEdit("temporary_allows.max_duration", formatAllowDurationCompact(Number(next)))}
            />
          </Field>
          <Toggle
            label="Include IP addresses"
            help="Without this, only blocked names can be allowed."
            value={allowPolicy.ips}
            onChange={(next) => onEdit("temporary_allows.ips", next)}
          />
        </>
      )}
      {allowPolicy.zeroDenied && (
        <div className="field">
          <Note title="Temporary allows denied by 0s limit">
            <p>
              Core currently denies temporary allows on this profile because its maximum duration is set to 0s. Turn
              this switch on to allow temporary exceptions up to 72 hours, or leave it off to keep them disabled.
            </p>
          </Note>
        </div>
      )}
      <FieldError message={fieldError} />
    </InheritedField>
  );
}

/**
 * Core inherits or stores a block response as a whole. The response and its lifetime still read and
 * reset on their own: one that is reset takes the default value while the other stays, and once
 * both have it, the profile inherits the whole again.
 */
function blockResponseResets(
  values: ProfileValues,
  defaults: ProfileValues,
  onEdit: (path: string, next: unknown) => void,
  onReset: (path: string) => void,
): { response?: () => void; ttl?: () => void } {
  if (!isSet("block_response", values)) return {};
  const inherit = () => onReset("block_response");
  const { type, ttl } = values.block_response;
  if (ttl === defaults.block_response.ttl) return { response: inherit };
  if (type === defaults.block_response.type) return { ttl: inherit };
  return {
    response: () => onEdit("block_response", { ...defaults.block_response, ttl }),
    ttl: () => onEdit("block_response.ttl", defaults.block_response.ttl),
  };
}

export function ProfileDnsPolicySections({
  values,
  defaults,
  providers,
  providersStatus,
  fieldErrors,
  onEdit,
  onReset,
  onToggleTemporaryAllows,
}: Readonly<{
  values: ProfileValues;
  defaults: ProfileValues;
  providers: readonly LookupProviderDef[];
  providersStatus?: ResourceReadState;
  fieldErrors: Record<string, string>;
  onEdit: (path: string, next: unknown) => void;
  onReset: (path: string) => void;
  onToggleTemporaryAllows: (enabled: boolean) => void;
}>) {
  const warnings = useMemo(() => profileWarnings(values), [values]);
  const blockedWarnings = useMemo(() => profileBlockedWarnings(values), [values]);
  const blockReset = blockResponseResets(values, defaults, onEdit, onReset);
  const queryLogOptions = useMemo(() => asChoiceOptions(QUERY_LOG), []);
  const blockResponseOptions = useMemo(() => asChoiceOptions(BLOCK_RESPONSE), []);
  const responseChecksOptions = useMemo(() => asChoiceOptions(RESPONSE_CHECKS), []);
  const privateReverseOptions = useMemo(() => asChoiceOptions(PRIVATE_REVERSE), []);

  const defaultFeedCategoriesLabel =
    defaults.traffic_alerts.feed_categories.length > 0
      ? defaults.traffic_alerts.feed_categories.map((c) => termLabel(CATEGORY, c)).join(", ")
      : "None";

  return (
    <>
      <Section title="Query logging">
        <InheritedField
          label="Query log"
          help="Choose which future queries Core stores for this profile. Active trials still record matching queries."
          baseline={termLabel(QUERY_LOG, defaults.query_log)}
          reset={isSet("query_log", values) ? () => onReset("query_log") : undefined}
        >
          <Choice
            label="Query log"
            value={values.query_log}
            options={queryLogOptions}
            onChange={(val) => onEdit("query_log", val)}
          />
          {QUERY_LOG[values.query_log]?.help && (
            <div className="field">
              <small>{QUERY_LOG[values.query_log]?.help}</small>
            </div>
          )}
          {warnings.query_log && (
            <div className="field">
              <Note severity="warning">
                <p>{warnings.query_log}</p>
              </Note>
            </div>
          )}
          {warnings.trial && (
            <div className="field">
              <Note severity="warning">
                <p>{warnings.trial}</p>
              </Note>
            </div>
          )}
          <FieldError message={fieldErrors.query_log} />
        </InheritedField>
      </Section>

      <Section title="Blocked replies & temporary allows">
        <InheritedField
          label="Block response"
          help="What devices receive for a blocked name."
          baseline={termLabel(BLOCK_RESPONSE, defaults.block_response.type)}
          reset={blockReset.response}
        >
          <Choice
            label="Block response"
            value={values.block_response.type}
            options={blockResponseOptions}
            onChange={(val) => onEdit("block_response.type", val)}
          />
          {values.block_response.type === "custom_ip" && (
            <div className="field">
              <small>Enter an IPv4 address, an IPv6 address, or both.</small>
              <Field label="Custom block IPv4 address" optional error={fieldErrors["block_response.ipv4"]}>
                <SettingInput
                  aria-label="Custom block IPv4 address"
                  placeholder="192.0.2.1"
                  value={values.block_response.ipv4 ?? ""}
                  onChange={(e) => onEdit("block_response.ipv4", e.target.value.trim() || null)}
                />
              </Field>
              <Field label="Custom block IPv6 address" optional error={fieldErrors["block_response.ipv6"]}>
                <SettingInput
                  aria-label="Custom block IPv6 address"
                  placeholder="2001:db8::1"
                  value={values.block_response.ipv6 ?? ""}
                  onChange={(e) => onEdit("block_response.ipv6", e.target.value.trim() || null)}
                />
              </Field>
            </div>
          )}
          <FieldError message={fieldErrors.block_response} />
        </InheritedField>

        <InheritedField
          label="Blocked reply lifetime (seconds)"
          help="How long devices can cache a blocked answer."
          baseline={String(defaults.block_response.ttl ?? 10)}
          reset={blockReset.ttl}
        >
          <SettingInput
            aria-label="Blocked reply lifetime (seconds)"
            type="number"
            step="any"
            value={values.block_response.ttl ?? ""}
            onChange={(e) => onEdit("block_response.ttl", e.target.value === "" ? null : Number(e.target.value))}
          />
          <FieldError message={fieldErrors["block_response.ttl"]} />
        </InheritedField>
        {blockedWarnings.length > 0 && (
          <Note severity="warning">
            {blockedWarnings.map((w) => (
              <p key={w}>{w}</p>
            ))}
          </Note>
        )}

        <TemporaryAllowsPolicyField
          values={values}
          defaults={defaults}
          fieldError={fieldErrors["temporary_allows.max_duration"] || fieldErrors.temporary_allows}
          onEdit={onEdit}
          onToggle={onToggleTemporaryAllows}
        />
      </Section>

      <Section title="DNS answers & cache">
        <InheritedField
          label="Answer lifetime (seconds)"
          help="Clamp minimum and maximum DNS answer TTLs returned to devices (0–604,800 seconds)."
          baseline={`${defaults.ttl.min ?? 0}–${defaults.ttl.max ?? 300} s`}
          reset={isSet("ttl", values) ? () => onReset("ttl") : undefined}
        >
          <div className="ttl-fields">
            <Field label="Minimum" error={fieldErrors["ttl.min"]}>
              <SettingInput
                aria-label="Minimum answer TTL (seconds)"
                type="number"
                step="any"
                value={values.ttl.min ?? ""}
                onChange={(e) => onEdit("ttl.min", e.target.value === "" ? null : Number(e.target.value))}
              />
            </Field>
            <Field label="Maximum" error={fieldErrors["ttl.max"]}>
              <SettingInput
                aria-label="Maximum answer TTL (seconds)"
                type="number"
                step="any"
                value={values.ttl.max ?? ""}
                onChange={(e) => onEdit("ttl.max", e.target.value === "" ? null : Number(e.target.value))}
              />
            </Field>
          </div>
          <FieldError message={fieldErrors.ttl} />
        </InheritedField>

        <InheritedField
          label="Answer checks"
          help="Choose whether CNAME targets and answer IP addresses are checked against block lists even after an allow bundle matched. They are always checked after a blocklist exception."
          baseline={termLabel(RESPONSE_CHECKS, defaults.response_checks)}
          reset={isSet("response_checks", values) ? () => onReset("response_checks") : undefined}
        >
          <Choice
            label="Answer checks"
            value={values.response_checks}
            options={responseChecksOptions}
            onChange={(val) => onEdit("response_checks", val)}
          />
          <FieldError message={fieldErrors.response_checks} />
        </InheritedField>

        <InheritedField
          label="Private reverse lookups"
          help="When no forward zone matches a private-range reverse lookup (PTR), answer NXDOMAIN locally or forward to the profile's upstream group."
          baseline={termLabel(PRIVATE_REVERSE, defaults.private_reverse)}
          reset={isSet("private_reverse", values) ? () => onReset("private_reverse") : undefined}
        >
          <Choice
            label="Private reverse lookups"
            value={values.private_reverse}
            options={privateReverseOptions}
            onChange={(val) => onEdit("private_reverse", val)}
          />
          <FieldError message={fieldErrors.private_reverse} />
        </InheritedField>
      </Section>

      <Section title="Traffic alerts">
        <InheritedField
          label="Feed categories that alert"
          help="Raise a traffic alert when a feed in these categories blocks a query. Clearing all disables feed traffic alerts without disabling blocking."
          baseline={defaultFeedCategoriesLabel}
          reset={
            isSet("traffic_alerts.feed_categories", values)
              ? () => onReset("traffic_alerts.feed_categories")
              : undefined
          }
        >
          <div className="field">
            <MultiChoice
              label="Feed categories that alert"
              noun="categories"
              value={values.traffic_alerts.feed_categories}
              onChange={(next) => onEdit("traffic_alerts.feed_categories", FEED_CATEGORY_IDS.filter((cat) => next.includes(cat)))}
              options={FEED_CATEGORY_IDS.map((cat) => ({ value: cat, label: termLabel(CATEGORY, cat) }))}
            />
            {values.traffic_alerts.feed_categories.length === 0 && (
              <small>No feed categories will raise traffic alerts.</small>
            )}
            <FieldError message={fieldErrors["traffic_alerts.feed_categories"]} />
          </div>
        </InheritedField>

        <TrafficAlertsLookupField
          values={values}
          providers={providers}
          providersStatus={providersStatus}
          fieldError={fieldErrors["traffic_alerts.lookup_providers"]}
          onEdit={(next) => onEdit("traffic_alerts.lookup_providers", next)}
          onReset={() => onReset("traffic_alerts.lookup_providers")}
        />
      </Section>
    </>
  );
}
