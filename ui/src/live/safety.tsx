import { useState } from "react";
import { ArrowLeft, ArrowRight, ArrowUpRight, ShieldAlert } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { StaleSettings, useSaveSettings, useSettings } from "@/api/queries/core";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEntities } from "@/api/queries/entities";
import { useBundleSafetyFindings, useSafetyFindingsByReference } from "@/api/queries/lists";
import type { BundleDef, BundleDetail, SafetyCheck, SafetyChecksSettings, SafetyFinding } from "@/api/types";
import {
  CATEGORY,
  SAFETY_CHECK_OVER,
  SAFETY_CHECK_PENDING,
  SAFETY_CHECK_STATE,
  SAFETY_FINDING,
} from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { FactList, InlineEdit, LinkRow, Note, Section, State } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { relativeTime } from "../../console/time";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

const CATEGORIES = ["security", "privacy", "mixed"] as const;
type FeedCategory = (typeof CATEGORIES)[number];

const DEFAULT_SAFETY: Record<FeedCategory, string[]> = {
  security: ["warn-common"],
  privacy: [],
  mixed: [],
};

function readCategoryRefs(
  cfg: SafetyChecksSettings | undefined,
  cat: FeedCategory,
): string[] {
  const list = cfg?.[cat];
  return Array.isArray(list) ? list : DEFAULT_SAFETY[cat];
}

function sameList(a: readonly string[], b: readonly string[]): boolean {
  const sa = [...new Set(a)].toSorted((x, y) => x.localeCompare(y));
  const sb = [...new Set(b)].toSorted((x, y) => x.localeCompare(y));
  return sa.length === sb.length && sa.every((v, i) => v === sb[i]);
}

function CategoryReferenceSelector({
  category,
  references,
  selected,
  disabled,
  onToggle,
}: Readonly<{
  category: FeedCategory;
  references: readonly BundleDef[];
  selected: readonly string[];
  disabled?: boolean;
  onToggle: (bundleId: string) => void;
}>) {
  const label = CATEGORY[category]?.label ?? category;
  return (
    <fieldset className="inherited-field" aria-label={label} disabled={disabled}>
      <div className="field-source">
        <strong>{label}</strong>
        <small className="muted">{CATEGORY[category]?.help}</small>
      </div>
      {references.length === 0 ? (
        <p className="muted">No reference bundles available.</p>
      ) : (
        <div className="chips">
          {references.map((ref) => {
            const id = ref.id ?? "";
            const checked = selected.includes(id);
            return (
              <label key={id} className="row">
                <input
                  type="checkbox"
                  checked={checked}
                  disabled={disabled}
                  onChange={() => onToggle(id)}
                  aria-label={`${label}: ${ref.name || id}`}
                />
                <span>{escapeControl(ref.name || id)}</span>
              </label>
            );
          })}
        </div>
      )}
    </fieldset>
  );
}

export function LiveSafetySettingsSection({ go }: Readonly<{ go: Go }>) {
  const { notify } = useLiveSession();
  const settingsQuery = useSettings();
  const bundlesQuery = useEntities("bundles");
  const refFindingsQuery = useSafetyFindingsByReference();
  const openAlertsQuery = useOpenAlerts();
  const saveSettings = useSaveSettings();

  const [draft, setDraft] = useState<Partial<Record<FeedCategory, string[]>>>({});
  const [pinnedVersion, setPinnedVersion] = useState<string | null>(null);
  const [staleConflict, setStaleConflict] = useState<StaleSettings | null>(null);
  const [overwriteError, setOverwriteError] = useState("");
  const [overwriteBusy, setOverwriteBusy] = useState(false);

  const settingsReady = Boolean(settingsQuery.data) && !settingsQuery.isPending && !settingsQuery.isError;
  const savedCfg = settingsQuery.data?.settings.safety_checks;
  const references = (bundlesQuery.data ?? []).filter((b) => b.purpose === "reference" && b.id);
  const incompleteAlerts = (openAlertsQuery.data ?? []).filter((a) => a.kind === "safety_check_incomplete");

  const currentFor = (cat: FeedCategory) => draft[cat] ?? readCategoryRefs(savedCfg, cat);
  const dirty = settingsReady && CATEGORIES.some((cat) => !sameList(currentFor(cat), readCategoryRefs(savedCfg, cat)));

  function toggleRef(cat: FeedCategory, refId: string) {
    if (!settingsReady) return;
    if (pinnedVersion === null && settingsQuery.data.version) {
      setPinnedVersion(settingsQuery.data.version);
    }
    const cur = currentFor(cat);
    const next = cur.includes(refId)
      ? cur.filter((x) => x !== refId)
      : [...cur, refId].toSorted((x, y) => x.localeCompare(y));
    setDraft((prev) => ({ ...prev, [cat]: next }));
    setStaleConflict(null);
    setOverwriteError("");
  }

  function buildPatch(): Record<string, unknown> {
    const safety_checks: Record<string, string[]> = {};
    for (const cat of CATEGORIES) {
      safety_checks[cat] = currentFor(cat);
    }
    return { safety_checks };
  }

  async function save(forceOverwrite = false) {
    const loadedVersion = pinnedVersion ?? settingsQuery.data?.version;
    if (!forceOverwrite && !loadedVersion) {
      throw new Error("Settings have not finished loading yet. Reload and try again.");
    }
    const patch = buildPatch();
    const baseVersion = forceOverwrite ? undefined : loadedVersion;
    try {
      await saveSettings.mutateAsync({ patch, baseVersion });
      setDraft({});
      setPinnedVersion(null);
      setStaleConflict(null);
      setOverwriteError("");
      notify("Safety check settings saved");
    } catch (e) {
      if (e instanceof StaleSettings) {
        setStaleConflict(e);
        return;
      }
      const msg = mapWriteError(e).message;
      if (forceOverwrite) {
        setOverwriteError(msg);
        return;
      }
      throw new Error(msg, { cause: e });
    }
  }

  async function handleForceOverwrite() {
    setOverwriteBusy(true);
    setOverwriteError("");
    try {
      await save(true);
    } finally {
      setOverwriteBusy(false);
    }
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

      {settingsQuery.error && (
        <Note severity="critical" title="Could not load settings">
          <p>{errorMessage(settingsQuery.error)}</p>
        </Note>
      )}

      {staleConflict && (
        <Note severity="warning" title="Settings changed elsewhere">
          <p>{staleConflict.message}</p>
          {overwriteError && <p>{overwriteError}</p>}
          <div className="live-banner-actions">
            <button
              type="button"
              className="action secondary"
              onClick={() => {
                setDraft({});
                setPinnedVersion(null);
                setStaleConflict(null);
                setOverwriteError("");
                void settingsQuery.refetch();
              }}
            >
              Reload
            </button>
            <button
              type="button"
              className="action primary"
              disabled={overwriteBusy || saveSettings.isPending}
              onClick={() => void handleForceOverwrite()}
            >
              {overwriteBusy ? "Saving…" : "Save mine over it"}
            </button>
          </div>
        </Note>
      )}

      {settingsQuery.isPending && <p>Loading safety settings…</p>}

      <InlineEdit
        dirty={dirty}
        submitDisabled={!settingsReady || overwriteBusy}
        cancel={() => {
          setDraft({});
          setPinnedVersion(null);
          setStaleConflict(null);
          setOverwriteError("");
        }}
        apply={() => save(false)}
      >
        {CATEGORIES.map((cat) => (
          <CategoryReferenceSelector
            key={cat}
            category={cat}
            references={references}
            selected={currentFor(cat)}
            disabled={!settingsReady}
            onToggle={(refId) => toggleRef(cat, refId)}
          />
        ))}
      </InlineEdit>

      {(refFindingsQuery.data ?? []).length > 0 && (
        <Section title="Reference bundles">
          {(refFindingsQuery.data ?? []).map((item) => (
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
      )}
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

function SafetyCheckRow({ check }: Readonly<{ check: SafetyCheck }>) {
  const stateLabel = SAFETY_CHECK_STATE[check.state]?.label ?? escapeControl(check.state);
  const pendingReason = check.pending ? SAFETY_CHECK_PENDING[check.pending]?.label : null;
  const overLabel = check.over ? SAFETY_CHECK_OVER[check.over]?.label ?? check.over : null;
  let targetName = "Unassigned feeds";
  if (!check.unassigned && check.bundle) {
    targetName = escapeControl(check.bundle);
  }
  return (
    <div className="row">
      <span>
        <strong>{targetName}</strong> against <strong>{escapeControl(check.reference)}</strong>{" "}
        <State tone={checkStateTone(check.state)}>{stateLabel}</State>
      </span>
      <small>
        {check.state === "checked" && check.checked_at && relativeTime(check.checked_at)}
        {check.state === "pending" && (pendingReason ?? "Waiting")}
        {check.state === "skipped" &&
          (overLabel ? `Over ${overLabel} limit (${fmt(check.limit)})` : escapeControl(check.reason ?? "Skipped"))}
      </small>
    </div>
  );
}

function SafetyFindingRow({ finding, go }: Readonly<{ finding: SafetyFinding; go: Go }>) {
  const kindLabel = SAFETY_FINDING[finding.kind]?.label ?? escapeControl(finding.kind);
  return (
    <tr>
      <td>
        <code>{escapeControl(finding.value)}</code>
        {finding.raw && <small>{escapeControl(finding.raw)}</small>}
      </td>
      <td>
        {finding.feed ? (
          <a className="text-link" {...go.link("feeds", finding.feed, undefined, "Records")}>
            {escapeControl(finding.feed)}
          </a>
        ) : (
          "—"
        )}
      </td>
      <td>
        <span>{kindLabel}</span>
        {finding.by_feed && <small> · {escapeControl(finding.by_feed)}</small>}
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
  const openAlertsQuery = useOpenAlerts();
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
        <a className="text-link" {...go.link("settings")}>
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
            <SafetyCheckRow key={`${c.bundle ?? "unassigned"}:${c.reference}:${c.kind}`} check={c} />
          ))}
        </div>
      )}

      {findingsQuery.error && (
        <Note severity="warning" title="Could not load safety findings">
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
              meta={alert.kind === "safety_finding" ? "Safety finding" : escapeControl(alert.kind)}
            />
          ))}
        </div>
      )}

      {findings && findings.counts.warn + findings.counts.allow > 0 && (
        <>
          <FactList
            rows={[
              { label: "Total findings", value: fmt(findings.counts.warn + findings.counts.allow) },
              { label: "Reference overlaps", value: fmt(findings.counts.warn) },
              { label: "Allow overrides", value: fmt(findings.counts.allow) },
            ]}
          />
          <div className="grid-scroll">
            <table aria-label="Safety findings" className="grid records">
              <thead>
                <tr>
                  <th>Name and rule</th>
                  <th>Source feed</th>
                  <th>Match</th>
                </tr>
              </thead>
              <tbody>
                {findings.findings.items.map((f) => (
                  <SafetyFindingRow key={f.id} finding={f} go={go} />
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
