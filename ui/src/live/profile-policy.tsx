import { Fragment, useMemo, type ReactNode } from "react";
import { ArrowDown, ArrowUp, Trash2 } from "lucide-react";
import { errorMessage } from "@/api/errors";
import type {
  BundleDef,
  EdgeView,
  LookupProviderDef,
  LookupScopeItem,
  ProfileDef,
  ProfileLookupScopes,
  ProxyDef,
  UpstreamDef,
  UpstreamGroupDef,
} from "@/api/types";
import { lookupProviderRouteProblem } from "./dns-groups";
import { scopeRefusal } from "@/features/lookup-providers/policy";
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
import { deepEqual } from "@/lib/merge";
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
  FactList,
  InheritedField,
  Note,
  Section,
  SettingInput,
  SettingLabel,
  Toggle,
  type FactRow,
} from "../../console/primitives";
import type { Go } from "../../console/routes";
import { ReadErrorNote } from "./read-note";
import { formatAllowDurationLabel, parseProfileTemporaryAllowPolicy } from "./temporary-allow";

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
    return <p>Loading {label}…</p>;
  }
  if (status.error && !status.hasData) {
    return (
      <ReadErrorNote
        title={`Could not load ${label}`}
        error={status.error}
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

function toggleStringId(list: readonly string[], id: string, checked: boolean): string[] {
  if (checked) return list.includes(id) ? [...list] : [...list, id];
  return list.filter((x) => x !== id);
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
  const missingSelected = useMemo(
    () => Array.from(new Set(selected.filter((id) => !byId.has(id)))),
    [selected, byId],
  );
  const blockedSet = useMemo(() => new Set(blockedIds), [blockedIds]);
  const confirmed = isResourceConfirmed(bundlesStatus);

  return (
    <fieldset className="field">
      <legend>
        <SettingLabel label={legend} help={help} />
      </legend>
      <ResourceReadNote label={legend.toLowerCase()} status={bundlesStatus} />
      {confirmed && visibleBundles.length === 0 && missingSelected.length === 0 && (
        <p>No {legend.toLowerCase()} configured.</p>
      )}
      {visibleBundles.map((b) => {
        const bid = b.id ?? "";
        const checked = selected.includes(bid);
        const blocked = !checked && blockedSet.has(bid);
        return (
          <label key={bid} className="row">
            <input
              type="checkbox"
              checked={checked}
              disabled={blocked}
              onChange={(e) => onChange(toggleStringId(selected, bid, e.target.checked))}
            />
            <span>
              {escapeControl(b.name || bid)}
              {b.trial_profile && <small> · Generated trial</small>}
              {blocked && blockedNote && <small> · {blockedNote}</small>}
            </span>
          </label>
        );
      })}
      {missingSelected.map((bid) => (
        <label key={`missing-${bid}`} className="row">
          <input type="checkbox" checked onChange={() => onChange(selected.filter((x) => x !== bid))} />
          <span>
            {escapeControl(bid)}
            {confirmed && <small> · Unavailable</small>}
          </span>
        </label>
      ))}
      {selected.length > 1 && (
        <div className="field" aria-label={`${legend} order`}>
          <small>Evaluation order (first match wins)</small>
          {selected.map((bid, idx) => {
            const label = byId.get(bid)?.name || bid;
            return (
              <div key={bid} className="provider-order">
                <span>
                  {idx + 1}. {escapeControl(label)}
                </span>
                <button
                  type="button"
                  className="icon"
                  aria-label={`Move ${label} up`}
                  disabled={idx === 0}
                  onClick={() => onChange(moved([...selected], idx, -1))}
                >
                  <ArrowUp size={14} />
                </button>
                <button
                  type="button"
                  className="icon"
                  aria-label={`Move ${label} down`}
                  disabled={idx === selected.length - 1}
                  onClick={() => onChange(moved([...selected], idx, 1))}
                >
                  <ArrowDown size={14} />
                </button>
              </div>
            );
          })}
        </div>
      )}
      {fieldError && (
        <span className="field-error" role="alert">
          {fieldError}
        </span>
      )}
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
    return `In scope of before-answering lookup ${scopes.map(escapeControl).join(", ")}`;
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
  const regularBlockBundles = useMemo(
    () => bundles.filter((b) => Boolean(b.id) && (b.purpose ?? "block") === "block" && !b.trial_profile),
    [bundles],
  );
  const activeGeneratedTrials = useMemo(
    () => bundles.filter((b) => Boolean(b.id) && Boolean(b.trial_profile) && selected.includes(b.id ?? "")),
    [bundles, selected],
  );
  const missingSelected = useMemo(
    () => Array.from(new Set(selected.filter((id) => !byId.has(id)))),
    [selected, byId],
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
      {confirmed &&
        regularBlockBundles.length === 0 &&
        activeGeneratedTrials.length === 0 &&
        missingSelected.length === 0 && <p>No block bundles available to trial.</p>}
      {regularBlockBundles.map((b) => {
        const bid = b.id ?? "";
        const label = b.name || bid;
        const checked = selected.includes(bid);
        const disableReason = trialDisableReason(bid, checked, values, providers);
        return (
          <label key={bid} className="row">
            <input
              type="checkbox"
              aria-label={`Trial bundle: ${label}`}
              checked={checked}
              disabled={disableReason !== null}
              onChange={(e) => onChange(toggleStringId(selected, bid, e.target.checked))}
            />
            <span>
              {escapeControl(label)}
              {disableReason && <small> · {disableReason}</small>}
            </span>
          </label>
        );
      })}
      {activeGeneratedTrials.map((b) => {
        const bid = b.id ?? "";
        const label = b.name || bid;
        const ownedHere = Boolean(profileId && b.trial_profile === profileId);
        return (
          <label key={`gen-${bid}`} className="row">
            <input
              type="checkbox"
              aria-label={`Trial bundle: ${label}`}
              checked
              disabled={ownedHere}
              onChange={() => onChange(selected.filter((x) => x !== bid))}
            />
            <span>
              {escapeControl(label)}
              <small>
                {" "}
                ·{" "}
                {ownedHere
                  ? "Generated single-feed trial (use Enforce or Stop on Overview)"
                  : "Generated trial"}
              </small>
            </span>
          </label>
        );
      })}
      {missingSelected.map((bid) => (
        <label key={`missing-trial-${bid}`} className="row">
          <input
            type="checkbox"
            aria-label={`Trial bundle: ${bid}`}
            checked
            onChange={() => onChange(selected.filter((x) => x !== bid))}
          />
          <span>
            {escapeControl(bid)}
            {confirmed && <small> · Unavailable</small>}
          </span>
        </label>
      ))}
      {selected.length > 0 && values.query_log !== "all" && (
        <small>{trialCoverage(values.query_log).text}</small>
      )}
      {fieldError && (
        <span className="field-error" role="alert">
          {fieldError}
        </span>
      )}
    </fieldset>
  );
}

function LookupAttachmentScopeDetails({
  attachment,
  displayName,
  bundles,
  bundlesStatus,
  trialBundles,
  onChange,
}: Readonly<{
  attachment: Attachment;
  displayName: string;
  bundles: readonly BundleDef[];
  bundlesStatus?: ResourceReadState;
  trialBundles: readonly string[];
  onChange: (next: Attachment) => void;
}>) {
  const eligibleBundles = useMemo(
    () => bundles.filter((b) => Boolean(b.id) && !b.trial_profile && scopeRefusal(b) === null),
    [bundles],
  );
  const byId = useMemo(() => new Map(bundles.map((b) => [b.id ?? "", b])), [bundles]);
  const trialSet = useMemo(() => new Set(trialBundles), [trialBundles]);
  const isBefore = attachment.timing === "before_answer";
  const scopeCount = attachment.include_bundles.length + attachment.exclude_bundles.length;
  const confirmed = isResourceConfirmed(bundlesStatus);

  function renderScopeList(
    title: string,
    selected: readonly string[],
    onUpdate: (next: string[]) => void,
  ) {
    const extraSelected = selected.filter((id) => !eligibleBundles.some((b) => b.id === id));
    return (
      <fieldset className="field">
        <legend>{title}</legend>
        {confirmed && eligibleBundles.length === 0 && extraSelected.length === 0 && (
          <p>No eligible bundles available.</p>
        )}
        {eligibleBundles.map((b) => {
          const bid = b.id ?? "";
          const checked = selected.includes(bid);
          const blockedByTrial = !checked && isBefore && trialSet.has(bid);
          return (
            <label key={bid} className="row">
              <input
                type="checkbox"
                checked={checked}
                disabled={blockedByTrial}
                aria-label={`${displayName} ${title.toLowerCase()}: ${b.name || bid}`}
                onChange={(e) => onUpdate(toggleStringId(selected, bid, e.target.checked))}
              />
              <span>
                {escapeControl(b.name || bid)}
                {blockedByTrial && <small> · On trial</small>}
              </span>
            </label>
          );
        })}
        {extraSelected.map((bid) => (
          <label key={`extra-${bid}`} className="row">
            <input
              type="checkbox"
              checked
              aria-label={`${displayName} ${title.toLowerCase()}: ${byId.get(bid)?.name || bid}`}
              onChange={() => onUpdate(selected.filter((x) => x !== bid))}
            />
            <span>
              {escapeControl(byId.get(bid)?.name || bid)}
              {confirmed && <small> · Unavailable for scope</small>}
            </span>
          </label>
        ))}
      </fieldset>
    );
  }

  return (
    <details className="field">
      <summary>
        Per-profile scope{scopeCount > 0 ? ` (${scopeCount} selected)` : " (optional)"}
      </summary>
      <ResourceReadNote label="bundles" status={bundlesStatus} />
      {renderScopeList("Include only bundles", attachment.include_bundles, (include_bundles) =>
        onChange({ ...attachment, include_bundles }),
      )}
      {renderScopeList("Skip bundles", attachment.exclude_bundles, (exclude_bundles) =>
        onChange({ ...attachment, exclude_bundles }),
      )}
    </details>
  );
}

export interface ProfileLookupScopesContext {
  data: ProfileLookupScopes | undefined;
  isPending: boolean;
  error: unknown;
  onRetry: () => void;
}

function bundleDisplayName(bundleId: string, bundleNames: ReadonlyMap<string, string>): string {
  return escapeControl(bundleNames.get(bundleId) || bundleId);
}

function formatEffectiveInclude(
  item: LookupScopeItem,
  bundleNames: ReadonlyMap<string, string>,
): string {
  const groups = item.effective_scope?.include_all_of ?? [];
  if (groups.length === 0) return "All names not excluded";
  const parts = groups.map((group) => {
    const src = group.from === "provider" ? "Provider scope" : "This profile";
    const names = group.bundles.map((bid) => bundleDisplayName(bid, bundleNames)).join(", ");
    return `${src}: ${names}`;
  });
  if (parts.length > 1) {
    return `Must match both — ${parts.join(" and ")}`;
  }
  return parts[0] ?? "All names not excluded";
}

function formatEffectiveExclude(
  item: LookupScopeItem,
  bundleNames: ReadonlyMap<string, string>,
): string {
  const excluded = item.effective_scope?.exclude_bundles ?? [];
  if (excluded.length === 0) return "None";
  const attSet = new Set(item.attachment_exclude_bundles);
  const provSet = new Set(item.provider_exclude_bundles);
  return excluded
    .map((bid) => {
      const name = bundleDisplayName(bid, bundleNames);
      const inAtt = attSet.has(bid);
      const inProv = provSet.has(bid);
      let tag = "provider";
      if (inAtt && inProv) tag = "provider & profile";
      else if (inAtt) tag = "profile";
      return `${name} (${tag})`;
    })
    .join(", ");
}

function renderSharedProfilesValue(
  sharedIds: readonly string[],
  profiles: readonly ProfileDef[],
  go: Go,
): ReactNode {
  const profileNames = new Map(profiles.map((p) => [p.id ?? "", p.name || p.id || ""]));
  return (
    <span>
      {sharedIds.map((pid, idx) => (
        <Fragment key={pid}>
          {idx > 0 ? ", " : ""}
          <a className="text-link" {...go.link("profiles", pid)}>
            {escapeControl(profileNames.get(pid) || pid)}
          </a>
        </Fragment>
      ))}
    </span>
  );
}

export function EffectiveLookupScopeSummary({
  item,
  bundles,
  profiles,
  isDirtyAttachment,
  go,
}: Readonly<{
  item: LookupScopeItem;
  bundles: readonly BundleDef[];
  profiles: readonly ProfileDef[];
  isDirtyAttachment?: boolean;
  go: Go;
}>) {
  const bundleNames = useMemo(
    () => new Map(bundles.map((b) => [b.id ?? "", b.name || b.id || ""])),
    [bundles],
  );

  if (!item.exists || !item.effective_scope) {
    return (
      <Note severity="warning" title="Lookup provider missing">
        <p>
          Core has no saved lookup provider <code>{escapeControl(item.provider)}</code>. Nothing is asked until the
          provider exists or is removed from this profile.
        </p>
      </Note>
    );
  }

  const qtypesText =
    item.effective_scope.qtypes.length > 0
      ? item.effective_scope.qtypes.map(escapeControl).join(", ")
      : "None (cached verdicts only)";

  const rows: FactRow[] = [
    { label: "Effective include", value: formatEffectiveInclude(item, bundleNames) },
    { label: "Effective exclude", value: formatEffectiveExclude(item, bundleNames) },
    { label: "Query types", value: qtypesText },
  ];
  if (item.shared_profiles.length > 0) {
    rows.push({
      label: "Shared with profiles",
      value: renderSharedProfilesValue(item.shared_profiles, profiles, go),
    });
  }

  return (
    <div className="field">
      <FactList rows={rows} />
      {item.shared_profiles.length > 0 && (
        <small>
          Changing provider-wide scope affects those shared profiles too; per-profile restrictions here apply only to this
          profile.
        </small>
      )}
      {isDirtyAttachment && (
        <Note title="Unsaved scope changes">
          <p>
            The effective scope above reflects the saved configuration on Core. Apply Changes to recalculate with your
            draft edits.
          </p>
        </Note>
      )}
    </div>
  );
}

function isAttachmentChanged(current: Attachment, saved: Attachment | undefined): boolean {
  if (!saved) return true;
  return (
    current.timing !== saved.timing ||
    !deepEqual(current.include_bundles, saved.include_bundles) ||
    !deepEqual(current.exclude_bundles, saved.exclude_bundles)
  );
}

function LookupAttachmentRow({
  attachment,
  index,
  total,
  provider,
  isUnavailable,
  routeProblem,
  scopeItem,
  isDirtyAttachment,
  isUnsavedAttachment,
  bundles,
  bundlesStatus,
  profiles,
  trialBundles,
  go,
  onMove,
  onRemove,
  onUpdate,
}: Readonly<{
  attachment: Attachment;
  index: number;
  total: number;
  provider: LookupProviderDef | undefined;
  isUnavailable: boolean;
  routeProblem?: string | null;
  scopeItem?: LookupScopeItem;
  isDirtyAttachment?: boolean;
  isUnsavedAttachment?: boolean;
  bundles: readonly BundleDef[];
  bundlesStatus?: ResourceReadState;
  profiles?: readonly ProfileDef[];
  trialBundles: readonly string[];
  go: Go;
  onMove: (step: -1 | 1) => void;
  onRemove: () => void;
  onUpdate: (next: Attachment) => void;
}>) {
  const displayName = provider?.name || attachment.provider;
  const timingOptions = useMemo(() => asChoiceOptions(LOOKUP_TIMING), []);

  return (
    <div className="verdict-rule">
      <div className="provider-order">
        <span>
          {index + 1}. {escapeControl(displayName)}
          {isUnavailable && <small> · Unavailable</small>}
        </span>
        {total > 1 && (
          <>
            <button
              type="button"
              className="icon"
              aria-label={`Move ${displayName} up`}
              disabled={index === 0}
              onClick={() => onMove(-1)}
            >
              <ArrowUp size={14} />
            </button>
            <button
              type="button"
              className="icon"
              aria-label={`Move ${displayName} down`}
              disabled={index === total - 1}
              onClick={() => onMove(1)}
            >
              <ArrowDown size={14} />
            </button>
          </>
        )}
        <button
          type="button"
          className="icon"
          aria-label={`Remove ${displayName}`}
          onClick={onRemove}
        >
          <Trash2 size={14} />
        </button>
      </div>
      <div className="field">
        Phase
        <Choice
          label={`Phase for ${displayName}`}
          value={attachment.timing}
          options={timingOptions}
          onChange={(nextTiming) => onUpdate({ ...attachment, timing: nextTiming as LookupTiming })}
        />
        {LOOKUP_TIMING[attachment.timing].help && <small>{LOOKUP_TIMING[attachment.timing].help}</small>}
      </div>
      {routeProblem && (
        <Note severity="warning" title="Route unavailable for this timing">
          <p>{routeProblem}</p>
        </Note>
      )}
      {scopeItem && (
        <EffectiveLookupScopeSummary
          item={scopeItem}
          bundles={bundles}
          profiles={profiles ?? []}
          isDirtyAttachment={isDirtyAttachment}
          go={go}
        />
      )}
      {!scopeItem && isUnsavedAttachment && (
        <small>Effective scope will be calculated by Core after you save this attachment.</small>
      )}
      <LookupAttachmentScopeDetails
        attachment={attachment}
        displayName={displayName}
        bundles={bundles}
        bundlesStatus={bundlesStatus}
        trialBundles={trialBundles}
        onChange={onUpdate}
      />
    </div>
  );
}

export function ProfileLookupProvidersField({
  values,
  savedAttachments,
  defaults,
  providers,
  providersStatus,
  lookupScopesCtx,
  profiles,
  groups,
  upstreams,
  proxies,
  edges,
  bundles,
  bundlesStatus,
  fieldErrors,
  onChangeAttachments,
  onEditBudget,
  onResetBudget,
  go,
}: Readonly<{
  values: ProfileValues;
  savedAttachments?: readonly Attachment[];
  defaults: ProfileValues;
  providers: readonly LookupProviderDef[];
  providersStatus: ResourceReadState;
  lookupScopesCtx?: ProfileLookupScopesContext;
  profiles?: readonly ProfileDef[];
  groups?: readonly UpstreamGroupDef[];
  upstreams?: readonly UpstreamDef[];
  proxies?: readonly ProxyDef[];
  edges?: readonly EdgeView[];
  bundles: readonly BundleDef[];
  bundlesStatus: ResourceReadState;
  fieldErrors: Record<string, string>;
  onChangeAttachments: (next: Attachment[]) => void;
  onEditBudget: (next: number | null) => void;
  onResetBudget: () => void;
  go: Go;
}>) {
  const providersConfirmed = isResourceConfirmed(providersStatus);
  const byId = useMemo(() => new Map(providers.map((p) => [p.id ?? "", p])), [providers]);
  const scopeByProvider = useMemo(
    () => new Map((lookupScopesCtx?.data?.items ?? []).map((item) => [item.provider, item])),
    [lookupScopesCtx?.data],
  );
  const savedByProvider = useMemo(
    () => new Map((savedAttachments ?? []).map((a) => [a.provider, a])),
    [savedAttachments],
  );
  const attachedIds = useMemo(
    () => new Set(values.lookup_providers.map((a) => a.provider)),
    [values.lookup_providers],
  );
  const availableToAdd = useMemo(
    () =>
      providers
        .filter((p) => Boolean(p.id) && !attachedIds.has(p.id ?? ""))
        .map((p) => ({ value: p.id ?? "", label: escapeControl(p.name || p.id || "") })),
    [providers, attachedIds],
  );

  const hasBeforeAnswer = values.lookup_providers.some((a) => a.timing === "before_answer");
  const budgetMs = values.before_answer_budget_ms;
  const cappedProviders = useMemo(() => {
    if (!hasBeforeAnswer || typeof budgetMs !== "number") return [];
    return values.lookup_providers
      .filter((a) => a.timing === "before_answer")
      .map((a) => byId.get(a.provider))
      .filter(
        (p): p is LookupProviderDef =>
          Boolean(p && typeof p.before_answer_timeout_ms === "number" && p.before_answer_timeout_ms > budgetMs),
      );
  }, [hasBeforeAnswer, budgetMs, values.lookup_providers, byId]);

  const lookupError =
    fieldErrors.lookup_providers ||
    fieldErrors["lookup_providers.include_bundles"] ||
    fieldErrors["lookup_providers.exclude_bundles"];

  return (
    <>
      <fieldset className="field">
        <legend>
          <SettingLabel
            label="Lookup providers"
            help="Consulted in this order. Providers asked before answering run on the edge within the lookup time budget and can block; providers asked after answering run on Core and only raise alerts."
          />
        </legend>
        <ResourceReadNote label="lookup providers" status={providersStatus} />
        {Boolean(lookupScopesCtx?.error) && values.lookup_providers.length > 0 && (
          <Note
            severity="warning"
            title="Could not load effective lookup scopes"
            action={
              <button type="button" className="text-link" onClick={lookupScopesCtx?.onRetry}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(lookupScopesCtx?.error)}</p>
          </Note>
        )}
        {providersConfirmed && providers.length === 0 && values.lookup_providers.length === 0 && (
          <p>
            No lookup providers configured.{" "}
            <a className="text-link" {...go.link("lookups")}>
              Manage lookup providers
            </a>
          </p>
        )}
        {values.lookup_providers.map((attachment, idx) => {
          const provider = byId.get(attachment.provider);
          const scopeItem = scopeByProvider.get(attachment.provider);
          const isUnavailable = (providersConfirmed && !provider) || scopeItem?.exists === false;
          const savedMatch = savedByProvider.get(attachment.provider);
          const isDirtyAttachment = savedAttachments !== undefined && isAttachmentChanged(attachment, savedMatch);
          const isUnsavedAttachment = savedAttachments !== undefined && !savedMatch;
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
              index={idx}
              total={values.lookup_providers.length}
              provider={provider}
              isUnavailable={isUnavailable}
              routeProblem={routeProblem}
              scopeItem={scopeItem}
              isDirtyAttachment={isDirtyAttachment}
              isUnsavedAttachment={isUnsavedAttachment}
              bundles={bundles}
              bundlesStatus={bundlesStatus}
              profiles={profiles}
              trialBundles={values.trial_bundles}
              go={go}
              onMove={(step) => onChangeAttachments(moved(values.lookup_providers, idx, step))}
              onRemove={() =>
                onChangeAttachments(values.lookup_providers.filter((_, i) => i !== idx))
              }
              onUpdate={(next) =>
                onChangeAttachments(values.lookup_providers.map((item, i) => (i === idx ? next : item)))
              }
            />
          );
        })}
        {availableToAdd.length > 0 && (
          <div className="field">
            Add lookup provider
            <Choice
              label="Add lookup provider"
              inherited="Attach a lookup provider…"
              value=""
              options={availableToAdd}
              onChange={(pid) => {
                if (!pid || attachedIds.has(pid)) return;
                onChangeAttachments([
                  ...values.lookup_providers,
                  { provider: pid, timing: "before_answer", include_bundles: [], exclude_bundles: [] },
                ]);
              }}
            />
          </div>
        )}
        {lookupError && (
          <span className="field-error" role="alert">
            {lookupError}
          </span>
        )}
      </fieldset>

      {hasBeforeAnswer && (
        <InheritedField
          label="Lookup time budget (ms)"
          help="Maximum time in milliseconds (1–10,000) the edge waits for before-answer lookup providers before answering."
          baseline={`${defaults.before_answer_budget_ms ?? 150} ms`}
          reset={isSet("before_answer_budget_ms", values) ? onResetBudget : undefined}
        >
          <div className="field">
            <SettingInput
              aria-label="Lookup time budget (ms)"
              type="number"
              step="any"
              value={values.before_answer_budget_ms ?? ""}
              onChange={(e) => onEditBudget(e.target.value === "" ? null : Number(e.target.value))}
            />
            {fieldErrors.before_answer_budget_ms && (
              <span className="field-error" role="alert">
                {fieldErrors.before_answer_budget_ms}
              </span>
            )}
            {cappedProviders.length > 0 && (
              <Note severity="warning">
                <p>
                  {cappedProviders.map((p) => escapeControl(p.name || p.id || "")).join(", ")}{" "}
                  {cappedProviders.length === 1 ? "has a timeout" : "have timeouts"} above this budget and will be capped at{" "}
                  {budgetMs} ms.
                </p>
              </Note>
            )}
          </div>
        </InheritedField>
      )}
    </>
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
          {providers.map((p) => {
            const pid = p.id ?? "";
            if (!pid) return null;
            const checked = selected.includes(pid);
            return (
              <label key={pid} className="row">
                <input
                  type="checkbox"
                  checked={checked}
                  aria-label={`Alert for lookup provider ${p.name || pid}`}
                  onChange={(e) => onEdit(toggleStringId(selected, pid, e.target.checked))}
                />
                <span>
                  {escapeControl(p.name || pid)}
                  {p.category && <small> · {termLabel(CATEGORY, p.category)}</small>}
                </span>
              </label>
            );
          })}
          {missingSelected.map((pid) => (
            <label key={`missing-${pid}`} className="row">
              <input
                type="checkbox"
                checked
                aria-label={`Alert for lookup provider ${pid}`}
                onChange={() => onEdit(selected.filter((x) => x !== pid))}
              />
              <span>
                {escapeControl(pid)}
                {confirmed && <small> · Unavailable</small>}
              </span>
            </label>
          ))}
          {selected.length === 0 && <small>No lookup providers will raise traffic alerts.</small>}
        </div>
      )}
      {fieldError && (
        <span className="field-error" role="alert">
          {fieldError}
        </span>
      )}
    </InheritedField>
  );
}

function TemporaryAllowsPolicyField({
  values,
  defaults,
  fieldError,
  onToggle,
}: Readonly<{
  values: ProfileValues;
  defaults: ProfileValues;
  fieldError: string | undefined;
  onToggle: (enabled: boolean) => void;
}>) {
  const allowPolicy = parseProfileTemporaryAllowPolicy(values.temporary_allows);
  const defaultPolicy = parseProfileTemporaryAllowPolicy(defaults.temporary_allows);
  const hasOverride =
    isSet("temporary_allows.self_service", values) ||
    isSet("temporary_allows.ips", values) ||
    isSet("temporary_allows.max_duration", values);
  const scopeLabel = allowPolicy.ips ? "names and IP addresses" : "names only";
  return (
    <InheritedField
      inline
      label="Temporary allows"
      help="Allow temporary exceptions for blocked names and IP addresses on this profile for up to 72 hours."
      baseline={defaultPolicy.enabled ? "On" : "Off"}
      reset={hasOverride ? () => onToggle(false) : undefined}
    >
      <Toggle inline label="Temporary allows" value={allowPolicy.enabled} onChange={onToggle} />
      {allowPolicy.isRestricted && (
        <div className="field">
          <Note title="Custom temporary allow limits active">
            <p>
              This profile currently limits temporary allows to {formatAllowDurationLabel(allowPolicy.maxDurationS)} (
              {scopeLabel}). Unrelated edits preserve these API limits; toggling this switch off and back on resets it
              to names and IP addresses up to 72 hours.
            </p>
          </Note>
        </div>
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
      {fieldError && (
        <span className="field-error" role="alert">
          {fieldError}
        </span>
      )}
    </InheritedField>
  );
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
          {fieldErrors.query_log && (
            <span className="field-error" role="alert">
              {fieldErrors.query_log}
            </span>
          )}
        </InheritedField>
      </Section>

      <Section title="Blocked replies & temporary allows">
        <InheritedField
          label="Block response"
          help="What devices receive for a blocked name and how long they can cache that blocked answer."
          baseline={`${termLabel(BLOCK_RESPONSE, defaults.block_response.type)}, ${defaults.block_response.ttl ?? 10}s`}
          reset={isSet("block_response", values) ? () => onReset("block_response") : undefined}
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
              <label className="field">
                Custom block IPv4 address
                <SettingInput
                  aria-label="Custom block IPv4 address"
                  placeholder="192.0.2.1"
                  value={values.block_response.ipv4 ?? ""}
                  onChange={(e) => onEdit("block_response.ipv4", e.target.value.trim() || null)}
                />
                {fieldErrors["block_response.ipv4"] && (
                  <span className="field-error" role="alert">
                    {fieldErrors["block_response.ipv4"]}
                  </span>
                )}
              </label>
              <label className="field">
                Custom block IPv6 address
                <SettingInput
                  aria-label="Custom block IPv6 address"
                  placeholder="2001:db8::1"
                  value={values.block_response.ipv6 ?? ""}
                  onChange={(e) => onEdit("block_response.ipv6", e.target.value.trim() || null)}
                />
                {fieldErrors["block_response.ipv6"] && (
                  <span className="field-error" role="alert">
                    {fieldErrors["block_response.ipv6"]}
                  </span>
                )}
              </label>
            </div>
          )}
          <label className="field">
            Blocked reply lifetime
            <SettingInput
              aria-label="Blocked reply lifetime (seconds)"
              type="number"
              step="any"
              value={values.block_response.ttl ?? ""}
              onChange={(e) =>
                onEdit("block_response.ttl", e.target.value === "" ? null : Number(e.target.value))
              }
            />
            {fieldErrors["block_response.ttl"] && (
              <span className="field-error" role="alert">
                {fieldErrors["block_response.ttl"]}
              </span>
            )}
          </label>
          {fieldErrors.block_response && (
            <span className="field-error" role="alert">
              {fieldErrors.block_response}
            </span>
          )}
          {blockedWarnings.length > 0 && (
            <div className="field">
              <Note severity="warning">
                {blockedWarnings.map((w) => (
                  <p key={w}>{w}</p>
                ))}
              </Note>
            </div>
          )}
        </InheritedField>

        <TemporaryAllowsPolicyField
          values={values}
          defaults={defaults}
          fieldError={fieldErrors["temporary_allows.max_duration"] || fieldErrors.temporary_allows}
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
            <label className="field">
              Minimum
              <SettingInput
                aria-label="Minimum answer TTL (seconds)"
                type="number"
                step="any"
                value={values.ttl.min ?? ""}
                onChange={(e) => onEdit("ttl.min", e.target.value === "" ? null : Number(e.target.value))}
              />
              {fieldErrors["ttl.min"] && (
                <span className="field-error" role="alert">
                  {fieldErrors["ttl.min"]}
                </span>
              )}
            </label>
            <label className="field">
              Maximum
              <SettingInput
                aria-label="Maximum answer TTL (seconds)"
                type="number"
                step="any"
                value={values.ttl.max ?? ""}
                onChange={(e) => onEdit("ttl.max", e.target.value === "" ? null : Number(e.target.value))}
              />
              {fieldErrors["ttl.max"] && (
                <span className="field-error" role="alert">
                  {fieldErrors["ttl.max"]}
                </span>
              )}
            </label>
          </div>
          {fieldErrors.ttl && (
            <span className="field-error" role="alert">
              {fieldErrors.ttl}
            </span>
          )}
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
          {fieldErrors.response_checks && (
            <span className="field-error" role="alert">
              {fieldErrors.response_checks}
            </span>
          )}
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
          {fieldErrors.private_reverse && (
            <span className="field-error" role="alert">
              {fieldErrors.private_reverse}
            </span>
          )}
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
            {FEED_CATEGORY_IDS.map((cat) => {
              const checked = values.traffic_alerts.feed_categories.includes(cat);
              return (
                <label key={cat} className="row">
                  <input
                    type="checkbox"
                    checked={checked}
                    aria-label={`Alert on ${termLabel(CATEGORY, cat)} feeds`}
                    onChange={(e) =>
                      onEdit(
                        "traffic_alerts.feed_categories",
                        toggleStringId(values.traffic_alerts.feed_categories, cat, e.target.checked),
                      )
                    }
                  />
                  <span>{termLabel(CATEGORY, cat)}</span>
                </label>
              );
            })}
            {values.traffic_alerts.feed_categories.length === 0 && (
              <small>No feed categories will raise traffic alerts.</small>
            )}
            {fieldErrors["traffic_alerts.feed_categories"] && (
              <span className="field-error" role="alert">
                {fieldErrors["traffic_alerts.feed_categories"]}
              </span>
            )}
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
