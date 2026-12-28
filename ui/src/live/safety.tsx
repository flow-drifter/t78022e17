import { useState } from "react";
import { ShieldAlert } from "lucide-react";
import {
  StaleSettings,
  usePinnedSettingsVersion,
  useSaveSettings,
  useSettings,
} from "@/api/queries/core";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEntities } from "@/api/queries/entities";
import { useSafetyFindingsByReference } from "@/api/queries/lists";
import type { BundleDef, SafetyChecksSettings } from "@/api/types";
import {
  CATEGORY,
} from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  MultiChoice,
  HeaderLink,
  InheritedField,
  InlineEdit,
  LinkRow,
  Note,
  Section,
  Toggle,
} from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { SettingsConflictBanner, useSettingsConflictReload } from "./administration";
import { FieldError } from "./field-error";
import { Loading, LoadingFields, type LoadingField } from "./loading";
import { useLiveSession } from "./provider";
import { ReadErrorNote } from "./read-note";
import { mapWriteError } from "./write-feedback";

const CATEGORIES = ["security", "privacy", "mixed"] as const;
export type SafetyCategory = (typeof CATEGORIES)[number];
export type SafetyDraft = Partial<Record<SafetyCategory, string[] | null>> & { major_sites?: boolean | null };

const MAJOR_SITES = "safety_checks.major_sites";
const MAJOR_SITES_TEXT =
  "Warn when a feed in a block bundle blocks a major site or a domain many sites rely on. This check does not change DNS answers.";
const LOADING_FIELDS: readonly LoadingField[] = [
  ...CATEGORIES.map((cat) => ({
    label: CATEGORY[cat]?.label ?? cat,
    description: CATEGORY[cat]?.help,
    control: "choice" as const,
  })),
  { label: "Major sites", description: MAJOR_SITES_TEXT, control: "switch" },
];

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

function referenceOptionsFor(references: readonly BundleDef[], selected: readonly string[]) {
  const out = references
    .filter((ref): ref is BundleDef & { id: string } => Boolean(ref.id))
    .map((ref) => ({ value: ref.id, label: escapeControl(ref.name || ref.id) }));
  const seen = new Set(out.map((o) => o.value));
  for (const id of selected) {
    if (!seen.has(id)) {
      out.push({ value: id, label: escapeControl(id) });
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
  onChange,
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
  onChange: (ids: string[]) => void;
}>) {
  const label = CATEGORY[category]?.label ?? category;
  const options = referenceOptionsFor(references, selected);
  const baseline = categoryBaselineLabel(category, references);
  let emptyBody: React.ReactNode = null;
  if (options.length === 0) {
    if (bundlesPending) {
      emptyBody = (
        <>
          <output className="sr">Loading reference bundles…</output>
          <span className="placeholder choice" aria-hidden="true" />
        </>
      );
    }
    else if (bundlesError) emptyBody = <p className="muted">Reference bundles unavailable.</p>;
    else emptyBody = <p className="muted">No reference bundles available.</p>;
  }
  return (
    <div>
      <InheritedField
        inline
        label={label}
        description={CATEGORY[category]?.help}
        baseline={baseline}
        reset={canReset ? onReset : undefined}
      >
        {options.length === 0 ? (
          emptyBody
        ) : (
          <MultiChoice
            noun="reference bundles"
            label={label + " reference bundles"}
            options={options}
            value={selected}
            edited={isDirty}
            disabled={disabled}
            onChange={onChange}
          />
        )}
        {isReset && <small className="muted">Resetting to Picket default ({baseline})</small>}
      </InheritedField>
      <FieldError message={fieldError} />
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
      {isPending && items.length === 0 && <Loading>Loading reference bundle findings…</Loading>}
      {error != null && (
        <ReadErrorNote title="Could not load reference bundle findings" error={error} onRetry={onRetry} />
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
  settingsError,
  bundlesError,
  onRetrySettings,
  onRetryBundles,
}: Readonly<{
  hasSettings: boolean;
  settingsError: unknown;
  bundlesError: unknown;
  onRetrySettings: () => void;
  onRetryBundles: () => void;
}>) {
  return (
    <>
      {settingsError != null && (
        <ReadErrorNote
          severity={hasSettings ? "warning" : "critical"}
          title={hasSettings ? "Could not refresh settings" : "Could not load settings"}
          error={settingsError}
          onRetry={onRetrySettings}
        />
      )}
      {bundlesError != null && (
        <ReadErrorNote title="Could not load reference bundles" error={bundlesError} onRetry={onRetryBundles} />
      )}
    </>
  );
}

export function LiveSafetySettingsSection({
  go,
  settingsLoading,
}: Readonly<{
  go: Go;
  /** The page still reads the settings, and says so if it can't. */
  settingsLoading: boolean;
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

  function clearDraftState() {
    setDraft({});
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
  // The draft holds it only while it differs from what is saved.
  const majorDirty = hasSettings && draft.major_sites !== undefined;
  const majorOn = draft.major_sites === undefined ? (savedCfg?.major_sites ?? true) : (draft.major_sites ?? true);
  const dirty = majorDirty || CATEGORIES.some((cat) => isDirty(cat));

  function clearErrors(fieldKey: string) {
    conflictReload.clearReloadError();
    setStaleConflict(null);
    setSaveError("");
    setFieldErrors((prev) =>
      prev[fieldKey] ? Object.fromEntries(Object.entries(prev).filter(([k]) => k !== fieldKey)) : prev,
    );
  }

  function putDraft(next: SafetyDraft) {
    setDraft(next);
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

  return (
    <section
      id="settings-safety"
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
            <HeaderLink link={go.link("alerts", String(alert.id))} label="View alert" />
          }
        >
          <p>One or more safety checks were skipped because a reference bundle exceeded the matcher limit.</p>
        </Note>
      ))}

      <SafetyLoadStatusNotes
        hasSettings={hasSettings}
        settingsError={settingsQuery.isError && !settingsLoading ? settingsQuery.error : null}
        bundlesError={bundlesQuery.isError ? bundlesQuery.error : null}
        onRetrySettings={() => void settingsQuery.refetch()}
        onRetryBundles={() => void bundlesQuery.refetch()}
      />

      {settingsLoading || settingsQuery.isPending ? (
        <LoadingFields fields={LOADING_FIELDS}>Loading safety settings…</LoadingFields>
      ) : (
        <InlineEdit
          title="Safety checks"
          dirty={dirty}
          error={saveError}
          saving={!hasSettings || saveSettings.isPending || conflictReload.reloading}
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
          {CATEGORIES.map((cat) => {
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
                onChange={(ids) => updateCategoryDraft(cat, ids.toSorted((x, y) => x.localeCompare(y)))}
              />
            );
          })}
          <InheritedField
            inline
            label="Major sites"
            description={MAJOR_SITES_TEXT}
            help="Checks names, wildcards and regular expressions for matches such as google.com and subdomains of gstatic.com."
            baseline="On"
            reset={
              draft.major_sites !== null && (stored.has(MAJOR_SITES) || majorDirty) ? () => updateMajorSites(null) : undefined
            }
          >
            <Toggle
              inline
              label="Warn when a feed blocks a major site"
              value={majorOn}
              edited={majorDirty}
              onChange={updateMajorSites}
            />
            {draft.major_sites === null && <small className="muted">Resetting to Picket default (On)</small>}
            <FieldError message={fieldErrors[MAJOR_SITES]} />
          </InheritedField>
        </InlineEdit>
      )}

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
