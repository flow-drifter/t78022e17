import { useMemo, useState } from "react";
import { ArrowLeft, ArrowRight, ArrowUpRight, ShieldAlert } from "lucide-react";
import { errorMessage } from "@/api/errors";
import {
  StaleSettings,
  usePinnedSettingsVersion,
  useSaveSettings,
  useSettings,
} from "@/api/queries/core";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEntities } from "@/api/queries/entities";
import { useBundleSafetyFindings, useSafetyFindingsByReference } from "@/api/queries/lists";
import type { BundleDef, BundleDetail, FeedDef, SafetyCheck, SafetyChecksSettings, SafetyFinding } from "@/api/types";
import {
  CATEGORY,
  SAFETY_CHECK_OVER,
  SAFETY_CHECK_PENDING,
  SAFETY_CHECK_STATE,
  SAFETY_FINDING,
} from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { FactList, InheritedField, InlineEdit, LinkRow, Note, Section, State } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { relativeTime } from "../../console/time";
import { SettingsConflictBanner, useSettingsConflictReload } from "./administration";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

const CATEGORIES = ["security", "privacy", "mixed"] as const;
export type SafetyCategory = (typeof CATEGORIES)[number];
export type SafetyDraft = Partial<Record<SafetyCategory, string[] | null>> & { major_sites?: boolean | null };

const MAJOR_SITES = "safety_checks.major_sites";
export const SAFETY_SETTING_PATHS: readonly string[] = [...CATEGORIES.map((cat) => `safety_checks.${cat}`), MAJOR_SITES];

const DEFAULT_SAFETY: Record<SafetyCategory, readonly string[]> = {
  security: ["warn-common"],
  privacy: [],
  mixed: [],
};

function readCategoryRefs(
  cfg: SafetyChecksSettings | undefined,
  cat: SafetyCategory,
): string[] {
  const list = cfg?.[cat];
  return Array.isArray(list) ? list : [...DEFAULT_SAFETY[cat]];
}

function sameList(a: readonly string[], b: readonly string[]): boolean {
  const sa = [...new Set(a)].toSorted((x, y) => x.localeCompare(y));
  const sb = [...new Set(b)].toSorted((x, y) => x.localeCompare(y));
  return sa.length === sb.length && sa.every((v, i) => v === sb[i]);
}

function isSafetyCategoryDirty(
  draft: SafetyDraft,
  savedCfg: SafetyChecksSettings | undefined,
  stored: ReadonlySet<string>,
  cat: SafetyCategory,
): boolean {
  if (!Object.hasOwn(draft, cat)) return false;
  const val = draft[cat];
  const key = `safety_checks.${cat}`;
  if (val === null) return stored.has(key);
  if (val === undefined) return false;
  return !sameList(val, readCategoryRefs(savedCfg, cat));
}

export function isSafetyCategoryOverridden(
  draft: SafetyDraft,
  stored: ReadonlySet<string>,
  cat: SafetyCategory,
): boolean {
  if (Object.hasOwn(draft, cat)) return draft[cat] !== null;
  return stored.has(`safety_checks.${cat}`);
}

/** Whether `safety_checks.major_sites` has a value of its own, with the draft applied. */
function isMajorSitesOverridden(draft: SafetyDraft, stored: ReadonlySet<string>): boolean {
  return draft.major_sites === undefined ? stored.has(MAJOR_SITES) : draft.major_sites !== null;
}

export function countSafetyOverrides(draft: SafetyDraft, stored: ReadonlySet<string>): number {
  const major = isMajorSitesOverridden(draft, stored) ? 1 : 0;
  return CATEGORIES.filter((cat) => isSafetyCategoryOverridden(draft, stored, cat)).length + major;
}

function categoryBaselineLabel(cat: SafetyCategory, references: readonly BundleDef[]): string {
  const defaults = DEFAULT_SAFETY[cat];
  if (defaults.length === 0) return "None";
  return defaults
    .map((id) => {
      const found = references.find((r) => r.id === id);
      return escapeControl(found?.name || id);
    })
    .join(", ");
}

function referenceOptionsFor(references: readonly BundleDef[], selected: readonly string[]): Array<{ id: string; label: string }> {
  const out = references
    .filter((ref): ref is BundleDef & { id: string } => Boolean(ref.id))
    .map((ref) => ({ id: ref.id, label: escapeControl(ref.name || ref.id) }));
  const seen = new Set(out.map((o) => o.id));
  for (const id of selected) {
    if (!seen.has(id)) {
      out.push({ id, label: escapeControl(id) });
      seen.add(id);
    }
  }
  return out;
}

function CategoryReferenceSelector({
  category,
  references,
  bundlesPending,
  bundlesError,
  selected,
  isReset,
  isDirty,
  canReset,
  disabled,
  fieldError,
  onReset,
  onToggle,
}: Readonly<{
  category: SafetyCategory;
  references: readonly BundleDef[];
  bundlesPending: boolean;
  bundlesError: boolean;
  selected: readonly string[];
  isReset: boolean;
  isDirty: boolean;
  canReset: boolean;
  disabled?: boolean;
  fieldError?: string;
  onReset?: () => void;
  onToggle: (bundleId: string) => void;
}>) {
  const label = CATEGORY[category]?.label ?? category;
  const options = referenceOptionsFor(references, selected);
  const baseline = categoryBaselineLabel(category, references);
  let emptyBody: React.ReactNode = null;
  if (options.length === 0) {
    if (bundlesPending) emptyBody = <p className="muted">Loading reference bundles…</p>;
    else if (bundlesError) emptyBody = <p className="muted">Reference bundles unavailable.</p>;
    else emptyBody = <p className="muted">No reference bundles available.</p>;
  }
  return (
    <div>
      <InheritedField
        label={label}
        description={CATEGORY[category]?.help}
        baseline={baseline}
        reset={canReset ? onReset : undefined}
      >
        {isReset && <small className="muted">Resetting to Picket default ({baseline})</small>}
        {options.length === 0 ? (
          emptyBody
        ) : (
          <div className="chips">
            {options.map((opt) => {
              const checked = selected.includes(opt.id);
              return (
                <label key={opt.id} className="row">
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={disabled}
                    data-unsaved={isDirty ? "true" : undefined}
                    onChange={() => onToggle(opt.id)}
                    aria-label={`${label}: ${opt.label}`}
                  />
                  <span>{opt.label}</span>
                </label>
              );
            })}
          </div>
        )}
      </InheritedField>
      {fieldError && (
        <span className="field-error" role="alert">
          {fieldError}
        </span>
      )}
    </div>
  );
}

function ReferenceFindingsSection({
  go,
  isPending,
  error,
  items,
  onRetry,
}: Readonly<{
  go: Go;
  isPending: boolean;
  error: unknown;
  items: ReadonlyArray<{
    bundle: string;
    name?: string | null;
    incomplete?: boolean;
    open_findings: number;
    checked_feeds: readonly string[];
    unassigned_feeds?: readonly string[];
  }>;
  onRetry: () => void;
}>) {
  if (!isPending && !error && items.length === 0) return null;
  return (
    <Section title="Reference bundles">
      {isPending && items.length === 0 && <p className="muted">Loading reference bundle findings…</p>}
      {error != null && (
        <Note
          severity="warning"
          title="Could not load reference bundle findings"
          action={
            <button type="button" className="text-link" onClick={onRetry}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(error)}</p>
        </Note>
      )}
      {items.map((item) => (
        <LinkRow
          key={item.bundle}
          go={go}
          page="bundles"
          id={item.bundle}
          label={escapeControl(item.name || item.bundle)}
          meta={referenceMeta(item)}
        />
      ))}
    </Section>
  );
}

function buildSafetySettingsPatch(
  draft: SafetyDraft,
  savedCfg: SafetyChecksSettings | undefined,
  stored: ReadonlySet<string>,
): Record<string, unknown> {
  const safety_checks: Record<string, string[] | boolean | null> = {};
  for (const cat of CATEGORIES) {
    if (!isSafetyCategoryDirty(draft, savedCfg, stored, cat)) continue;
    const val = draft[cat];
    safety_checks[cat] = val === null ? null : (val ?? readCategoryRefs(savedCfg, cat));
  }
  if (draft.major_sites !== undefined) safety_checks.major_sites = draft.major_sites;
  return { safety_checks };
}

function SafetyLoadStatusNotes({
  hasSettings,
  settingsPending,
  settingsError,
  bundlesError,
  onRetrySettings,
  onRetryBundles,
}: Readonly<{
  hasSettings: boolean;
  settingsPending: boolean;
  settingsError: unknown;
  bundlesError: unknown;
  onRetrySettings: () => void;
  onRetryBundles: () => void;
}>) {
  return (
    <>
      {settingsError != null && (
        <Note
          severity={hasSettings ? "warning" : "critical"}
          title={hasSettings ? "Could not refresh settings" : "Could not load settings"}
          action={
            <button type="button" className="text-link" onClick={onRetrySettings}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(settingsError)}</p>
        </Note>
      )}
      {bundlesError != null && (
        <Note
          severity="warning"
          title="Could not load reference bundles"
          action={
            <button type="button" className="text-link" onClick={onRetryBundles}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(bundlesError)}</p>
        </Note>
      )}
      {settingsPending && !hasSettings && <p>Loading safety settings…</p>}
    </>
  );
}

export function LiveSafetySettingsSection({
  go,
  overridesOnly = false,
  onDraftChange,
}: Readonly<{
  go: Go;
  overridesOnly?: boolean;
  onDraftChange?: (next: SafetyDraft) => void;
}>) {
  const { notify } = useLiveSession();
  const settingsQuery = useSettings();
  const bundlesQuery = useEntities("bundles");
  const refFindingsQuery = useSafetyFindingsByReference();
  const openAlertsQuery = useOpenAlerts();
  const saveSettings = useSaveSettings();

  const [draft, setDraft] = useState<SafetyDraft>({});
  const [pinnedVersion, setPinnedVersion] = usePinnedSettingsVersion();
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const [staleConflict, setStaleConflict] = useState<StaleSettings | null>(null);

  function replaceDraft(next: SafetyDraft) {
    setDraft(next);
    onDraftChange?.(next);
  }

  function clearDraftState() {
    replaceDraft({});
    setPinnedVersion(null);
    setFieldErrors({});
    setSaveError("");
    setStaleConflict(null);
  }

  const conflictReload = useSettingsConflictReload(clearDraftState);

  function resetAllDraft() {
    conflictReload.clearReloadError();
    clearDraftState();
  }

  const hasSettings = Boolean(settingsQuery.data);
  const stored = new Set(settingsQuery.data?.stored ?? []);
  const savedCfg = settingsQuery.data?.settings.safety_checks;
  const references = (bundlesQuery.data ?? []).filter((b) => b.purpose === "reference" && b.id);
  const incompleteAlerts = (openAlertsQuery.data ?? []).filter((a) => a.kind === "safety_check_incomplete");

  const currentFor = (cat: SafetyCategory): string[] => {
    if (!Object.hasOwn(draft, cat)) return readCategoryRefs(savedCfg, cat);
    const val = draft[cat];
    if (val === null) return [...DEFAULT_SAFETY[cat]];
    return val ?? readCategoryRefs(savedCfg, cat);
  };
  const isDirty = (cat: SafetyCategory) => hasSettings && isSafetyCategoryDirty(draft, savedCfg, stored, cat);
  const isOverridden = (cat: SafetyCategory) => isSafetyCategoryOverridden(draft, stored, cat);
  // The draft holds it only while it differs from what is saved.
  const majorDirty = hasSettings && draft.major_sites !== undefined;
  const majorOn = draft.major_sites === undefined ? (savedCfg?.major_sites ?? true) : (draft.major_sites ?? true);
  const majorVisible = !overridesOnly || isMajorSitesOverridden(draft, stored) || majorDirty;
  const dirty = majorDirty || CATEGORIES.some((cat) => isDirty(cat));
  const visibleCategories = CATEGORIES.filter((cat) => !overridesOnly || isOverridden(cat) || isDirty(cat));

  function clearErrors(fieldKey: string) {
    conflictReload.clearReloadError();
    setStaleConflict(null);
    setSaveError("");
    setFieldErrors((prev) =>
      prev[fieldKey] ? Object.fromEntries(Object.entries(prev).filter(([k]) => k !== fieldKey)) : prev,
    );
  }

  function putDraft(next: SafetyDraft) {
    replaceDraft(next);
    if (Object.keys(next).length === 0) setPinnedVersion(null);
    else if (pinnedVersion === null && settingsQuery.data?.version) setPinnedVersion(settingsQuery.data.version);
  }

  function updateMajorSites(nextVal: boolean | null) {
    if (!hasSettings) return;
    clearErrors(MAJOR_SITES);
    const { major_sites: _, ...next }: SafetyDraft = draft;
    const same = nextVal === null ? !stored.has(MAJOR_SITES) : nextVal === (savedCfg?.major_sites ?? true);
    putDraft(same ? next : { ...next, major_sites: nextVal });
  }

  function updateCategoryDraft(cat: SafetyCategory, nextVal: string[] | null | undefined) {
    if (!hasSettings) return;
    clearErrors(`safety_checks.${cat}`);
    const next: SafetyDraft = { ...draft };
    const saved = readCategoryRefs(savedCfg, cat);
    if (nextVal === undefined || (Array.isArray(nextVal) && sameList(nextVal, saved))) {
      Reflect.deleteProperty(next, cat);
    } else {
      next[cat] = nextVal;
    }
    putDraft(next);
  }

  function toggleRef(cat: SafetyCategory, refId: string) {
    const cur = currentFor(cat);
    const next = cur.includes(refId)
      ? cur.filter((x) => x !== refId)
      : [...cur, refId].toSorted((x, y) => x.localeCompare(y));
    updateCategoryDraft(cat, next);
  }

  function resetCategory(cat: SafetyCategory) {
    const key = `safety_checks.${cat}`;
    updateCategoryDraft(cat, stored.has(key) ? null : undefined);
  }

  async function save(forceOverwrite = false) {
    setSaveError("");
    const loadedVersion = pinnedVersion ?? settingsQuery.data?.version;
    if (!forceOverwrite && !loadedVersion) {
      throw new Error("Settings have not finished loading yet. Reload and try again.");
    }
    const patch = buildSafetySettingsPatch(draft, savedCfg, stored);
    setFieldErrors({});
    conflictReload.clearReloadError();
    setStaleConflict(null);
    try {
      await saveSettings.mutateAsync({
        patch,
        baseVersion: forceOverwrite ? undefined : loadedVersion,
      });
      resetAllDraft();
      notify("Safety check settings saved");
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      if (mapped.staleSettings) {
        setStaleConflict(mapped.staleSettings);
        return;
      }
      throw new Error(mapped.message, { cause: e });
    }
  }

  const handleOverwrite = () => {
    void save(true).catch((err: unknown) => {
      setSaveError(err instanceof Error ? err.message : String(err));
    });
  };

  const hasAlertsOrErrors =
    incompleteAlerts.length > 0 || settingsQuery.isError || bundlesQuery.isError || refFindingsQuery.isError;
  if (overridesOnly && visibleCategories.length === 0 && !majorVisible && !dirty && !hasAlertsOrErrors) {
    return null;
  }

  return (
    <section
      id="settings-safety"
      className="live-card"
      data-settings-loading={settingsQuery.isPending || bundlesQuery.isPending ? "true" : undefined}
    >
      <h2>
        <ShieldAlert size={16} /> Safety checks
      </h2>
      <p>
        Choose which reference bundles check feeds in each category. Checks apply to unassigned feeds and feeds in
        block bundles, never block DNS queries on their own, and protect selected reference bundles from deletion.
      </p>

      {incompleteAlerts.map((alert) => (
        <Note
          key={alert.id}
          severity="warning"
          title={escapeControl(alert.title)}
          action={
            <a className="text-link" {...go.link("alerts", String(alert.id))}>
              View alert <ArrowUpRight size={14} />
            </a>
          }
        >
          <p>One or more safety checks were skipped because a reference bundle exceeded the matcher limit.</p>
        </Note>
      ))}

      <SafetyLoadStatusNotes
        hasSettings={hasSettings}
        settingsPending={settingsQuery.isPending}
        settingsError={settingsQuery.isError ? settingsQuery.error : null}
        bundlesError={bundlesQuery.isError ? bundlesQuery.error : null}
        onRetrySettings={() => void settingsQuery.refetch()}
        onRetryBundles={() => void bundlesQuery.refetch()}
      />

      <InlineEdit
        dirty={dirty}
        error={saveError}
        submitDisabled={!hasSettings || saveSettings.isPending}
        cancel={resetAllDraft}
        apply={() => save(false)}
        footerNote={
          staleConflict && (
            <SettingsConflictBanner
              conflict={staleConflict}
              saving={saveSettings.isPending}
              reloading={conflictReload.reloading}
              reloadError={conflictReload.reloadError}
              onReload={() => void conflictReload.reloadSettings()}
              onOverwrite={handleOverwrite}
            />
          )
        }
      >
        {visibleCategories.map((cat) => {
          const isReset = draft[cat] === null;
          const catDirty = isDirty(cat);
          const canReset = !isReset && (stored.has(`safety_checks.${cat}`) || catDirty);
          return (
            <CategoryReferenceSelector
              key={cat}
              category={cat}
              references={references}
              bundlesPending={bundlesQuery.isPending && !bundlesQuery.data}
              bundlesError={bundlesQuery.isError}
              selected={currentFor(cat)}
              isReset={isReset}
              isDirty={catDirty}
              canReset={canReset}
              disabled={!hasSettings}
              fieldError={fieldErrors[`safety_checks.${cat}`]}
              onReset={() => resetCategory(cat)}
              onToggle={(refId) => toggleRef(cat, refId)}
            />
          );
        })}
        {majorVisible && (
          <InheritedField
            label="Major sites"
            description="Raise an alert when a feed of a block bundle blocks a site much of the web needs, such as google.com, or what loads from below gstatic.com, by a name, a wildcard or a regex. It changes no answer."
            baseline="On"
            reset={
              draft.major_sites !== null && (stored.has(MAJOR_SITES) || majorDirty) ? () => updateMajorSites(null) : undefined
            }
          >
            {draft.major_sites === null && <small className="muted">Resetting to Picket default (On)</small>}
            <label className="row">
              <input
                type="checkbox"
                checked={majorOn}
                disabled={!hasSettings}
                data-unsaved={majorDirty ? "true" : undefined}
                onChange={() => updateMajorSites(!majorOn)}
              />
              <span>Warn when a feed blocks a major site</span>
            </label>
            {fieldErrors[MAJOR_SITES] && (
              <span className="field-error" role="alert">
                {fieldErrors[MAJOR_SITES]}
              </span>
            )}
          </InheritedField>
        )}
      </InlineEdit>

      <ReferenceFindingsSection
        go={go}
        isPending={refFindingsQuery.isPending}
        error={refFindingsQuery.error}
        items={refFindingsQuery.data ?? []}
        onRetry={() => void refFindingsQuery.refetch()}
      />
    </section>
  );
}

function referenceMeta(item: {
  incomplete?: boolean;
  open_findings: number;
  checked_feeds: readonly string[];
  unassigned_feeds?: readonly string[];
}): string {
  if (item.incomplete) return "Incomplete check";
  const unassignedSuffix = item.unassigned_feeds?.length
    ? ` (${fmt(item.unassigned_feeds.length)} unassigned)`
    : "";
  return `${fmt(item.open_findings)} open · ${fmt(item.checked_feeds.length)} feeds${unassignedSuffix}`;
}

function checkStateTone(state: string): string {
  if (state === "checked") return "green";
  if (state === "skipped") return "amber";
  return "blue";
}

function safetyAlertMeta(kind: string): string {
  if (kind === "safety_finding") return "Warning finding";
  if (kind === "allow_override") return "Allow override";
  return escapeControl(kind);
}

function BundleEntityRef({
  id,
  bundlesById,
  bundlesLoaded,
  go,
}: Readonly<{
  id: string;
  bundlesById: ReadonlyMap<string, BundleDef>;
  bundlesLoaded: boolean;
  go: Go;
}>) {
  const found = bundlesById.get(id);
  if (found) {
    return (
      <a className="text-link" {...go.link("bundles", id)}>
        {escapeControl(found.name || id)}
      </a>
    );
  }
  if (bundlesLoaded) {
    return (
      <span>
        {escapeControl(id)} <small className="muted">(deleted bundle)</small>
      </span>
    );
  }
  return <span>{escapeControl(id)}</span>;
}

function FeedEntityRef({
  id,
  feedsById,
  feedsLoaded,
  go,
}: Readonly<{
  id: string;
  feedsById: ReadonlyMap<string, FeedDef>;
  feedsLoaded: boolean;
  go: Go;
}>) {
  const found = feedsById.get(id);
  if (found) {
    return (
      <a className="text-link" {...go.link("feeds", id, undefined, "Records")}>
        {escapeControl(found.name || id)}
      </a>
    );
  }
  if (feedsLoaded) {
    return (
      <span>
        {escapeControl(id)} <small className="muted">(deleted feed)</small>
      </span>
    );
  }
  return <span>{escapeControl(id)}</span>;
}

function SafetyCheckRow({
  check,
  bundlesById,
  bundlesLoaded,
  go,
}: Readonly<{
  check: SafetyCheck;
  bundlesById: ReadonlyMap<string, BundleDef>;
  bundlesLoaded: boolean;
  go: Go;
}>) {
  const stateLabel = SAFETY_CHECK_STATE[check.state]?.label ?? escapeControl(check.state);
  const pendingReason = check.pending ? SAFETY_CHECK_PENDING[check.pending]?.label : null;
  const overLabel = check.over ? SAFETY_CHECK_OVER[check.over]?.label ?? check.over : null;
  const isAllow = check.kind === "allow";
  return (
    <div className="row">
      <span>
        <State tone={isAllow ? "blue" : "amber"}>{isAllow ? "Allow override" : "Warning check"}</State>{" "}
        {check.unassigned || !check.bundle ? (
          <strong>Unassigned feeds</strong>
        ) : (
          <strong>
            <BundleEntityRef id={check.bundle} bundlesById={bundlesById} bundlesLoaded={bundlesLoaded} go={go} />
          </strong>
        )}{" "}
        against{" "}
        <strong>
          <BundleEntityRef id={check.reference} bundlesById={bundlesById} bundlesLoaded={bundlesLoaded} go={go} />
        </strong>{" "}
        <State tone={checkStateTone(check.state)}>{stateLabel}</State>
      </span>
      <small>
        {check.state === "checked" && check.checked_at && relativeTime(check.checked_at)}
        {check.state === "pending" && (pendingReason ?? "Waiting")}
        {check.state === "skipped" &&
          (overLabel ? `Over ${overLabel} limit (${fmt(check.limit ?? 0)})` : escapeControl(check.reason ?? "Skipped"))}
      </small>
    </div>
  );
}

function SafetyFindingRow({
  finding,
  currentBundleId,
  bundlesById,
  bundlesLoaded,
  feedsById,
  feedsLoaded,
  go,
}: Readonly<{
  finding: SafetyFinding;
  currentBundleId: string;
  bundlesById: ReadonlyMap<string, BundleDef>;
  bundlesLoaded: boolean;
  feedsById: ReadonlyMap<string, FeedDef>;
  feedsLoaded: boolean;
  go: Go;
}>) {
  const isAllow = finding.kind === "allow";
  const kindLabel =
    isAllow
      ? (SAFETY_FINDING.allow?.label ?? "Allow override")
      : (SAFETY_FINDING[finding.kind]?.label ?? "Reference warning");
  const showOtherBlockBundle = Boolean(finding.bundle && finding.bundle !== currentBundleId);
  const showByBundle = Boolean(finding.by_bundle && finding.by_bundle !== currentBundleId);
  return (
    <tr>
      <td>
        <code>{escapeControl(finding.value)}</code>
        {finding.raw && <small>{escapeControl(finding.raw)}</small>}
      </td>
      <td>
        {finding.feed ? (
          <FeedEntityRef id={finding.feed} feedsById={feedsById} feedsLoaded={feedsLoaded} go={go} />
        ) : (
          "—"
        )}
        {showOtherBlockBundle && finding.bundle && (
          <div className="under">
            In{" "}
            <BundleEntityRef
              id={finding.bundle}
              bundlesById={bundlesById}
              bundlesLoaded={bundlesLoaded}
              go={go}
            />
          </div>
        )}
      </td>
      <td>
        <State tone={isAllow ? "blue" : "amber"}>{kindLabel}</State>
        {showByBundle && finding.by_bundle && (
          <div className="under">
            {isAllow ? "Overridden by " : "Matched in "}
            <BundleEntityRef
              id={finding.by_bundle}
              bundlesById={bundlesById}
              bundlesLoaded={bundlesLoaded}
              go={go}
            />
          </div>
        )}
        {finding.by_feed && (
          <div className="under">
            Feed{" "}
            <FeedEntityRef id={finding.by_feed} feedsById={feedsById} feedsLoaded={feedsLoaded} go={go} />
          </div>
        )}
      </td>
    </tr>
  );
}

export function LiveBundleSafetySection({
  bundle,
  detail,
  go,
}: Readonly<{
  bundle: BundleDef;
  detail: BundleDetail | undefined;
  go: Go;
}>) {
  const bundleId = bundle.id ?? "";
  const [cursorStack, setCursorStack] = useState<string[]>([]);
  const cursor = cursorStack.at(-1);
  const findingsQuery = useBundleSafetyFindings(bundleId, { limit: 25, ...(cursor ? { cursor } : {}) });
  const bundlesQuery = useEntities("bundles");
  const feedsQuery = useEntities("feeds");
  const openAlertsQuery = useOpenAlerts();

  const bundlesById = useMemo(
    () => new Map((bundlesQuery.data ?? []).filter((b): b is BundleDef & { id: string } => Boolean(b.id)).map((b) => [b.id, b])),
    [bundlesQuery.data],
  );
  const feedsById = useMemo(
    () => new Map((feedsQuery.data ?? []).filter((f): f is FeedDef & { id: string } => Boolean(f.id)).map((f) => [f.id, f])),
    [feedsQuery.data],
  );

  const checks = detail?.safety_checks ?? [];
  const findings = findingsQuery.data;
  const incompleteAlert = (openAlertsQuery.data ?? []).find(
    (a) => a.kind === "safety_check_incomplete" && (a.bundle === bundleId || checks.some((c) => c.reference === a.bundle)),
  );
  const hasSkipped = checks.some((c) => c.state === "skipped");

  return (
    <Section
      title="Safety checks"
      action={
        <a className="text-link" {...go.link("settings", "safety")}>
          Safety settings <ArrowUpRight size={14} />
        </a>
      }
    >
      {(hasSkipped || incompleteAlert) && (
        <Note
          severity="warning"
          title="Safety check incomplete"
          action={
            incompleteAlert && (
              <a className="text-link" {...go.link("alerts", String(incompleteAlert.id))}>
                View alert <ArrowUpRight size={14} />
              </a>
            )
          }
        >
          <p>
            A reference or allow bundle exceeded the safety-check limit so findings may be incomplete. This clears
            automatically once a subsequent check completes.
          </p>
        </Note>
      )}

      {checks.length === 0 ? (
        <p className="muted">No safety checks apply to this bundle.</p>
      ) : (
        <div className="check-history">
          {checks.map((c) => (
            <SafetyCheckRow
              key={`${c.bundle ?? "unassigned"}:${c.reference}:${c.kind}`}
              check={c}
              bundlesById={bundlesById}
              bundlesLoaded={bundlesQuery.isSuccess}
              go={go}
            />
          ))}
        </div>
      )}

      {findingsQuery.error && (
        <Note
          severity="warning"
          title="Could not load safety findings"
          action={
            <button type="button" className="text-link" onClick={() => void findingsQuery.refetch()}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(findingsQuery.error)}</p>
        </Note>
      )}

      {findings && findings.alerts.length > 0 && (
        <div className="check-history">
          {findings.alerts.map((alert) => (
            <LinkRow
              key={alert.id}
              go={go}
              page="alerts"
              id={String(alert.id)}
              label={escapeControl(alert.title)}
              meta={safetyAlertMeta(alert.kind)}
            />
          ))}
        </div>
      )}

      {findings && findings.counts.warn + findings.counts.allow > 0 && (
        <>
          <FactList
            rows={[
              { label: "Total findings", value: fmt(findings.counts.warn + findings.counts.allow) },
              { label: "Warning findings", value: fmt(findings.counts.warn) },
              { label: "Allow overrides", value: fmt(findings.counts.allow) },
            ]}
          />
          <div className="grid-scroll">
            <table aria-label="Safety findings" className="grid records">
              <thead>
                <tr>
                  <th>Name and rule</th>
                  <th>Source</th>
                  <th>Match</th>
                </tr>
              </thead>
              <tbody>
                {findings.findings.items.map((f) => (
                  <SafetyFindingRow
                    key={f.id}
                    finding={f}
                    currentBundleId={bundleId}
                    bundlesById={bundlesById}
                    bundlesLoaded={bundlesQuery.isSuccess}
                    feedsById={feedsById}
                    feedsLoaded={feedsQuery.isSuccess}
                    go={go}
                  />
                ))}
              </tbody>
            </table>
          </div>
          {(cursorStack.length > 0 || findings.findings.next_cursor) && (
            <div className="pager">
              <button
                type="button"
                className="icon"
                aria-label="Previous findings page"
                disabled={cursorStack.length === 0}
                onClick={() => setCursorStack((prev) => prev.slice(0, -1))}
              >
                <ArrowLeft size={15} />
              </button>
              <button
                type="button"
                className="icon"
                aria-label="Next findings page"
                disabled={!findings.findings.next_cursor}
                onClick={() => {
                  if (findings.findings.next_cursor) {
                    setCursorStack((prev) => [...prev, findings.findings.next_cursor ?? ""]);
                  }
                }}
              >
                <ArrowRight size={15} />
              </button>
            </div>
          )}
        </>
      )}
    </Section>
  );
}
