import { useMemo, useState } from "react";
import { ArrowUpRight, FileCheck, Globe, SearchCheck } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { useOpenAlerts } from "@/api/queries/alerts";
import { StaleSettings, useSaveSettings, useSettings } from "@/api/queries/core";
import { useEntities } from "@/api/queries/entities";
import {
  useDnssecQueue,
  useRecentDnssecResults,
  type DnssecOutcomeFilter,
} from "@/api/queries/network";
import type {
  Alert,
  CrosscheckConflict,
  DnssecResult,
  ForwardZoneDef,
  ProfileDef,
  SettingsView,
  UpstreamDef,
  UpstreamGroupDef,
} from "@/api/types";
import {
  crosscheckConflicts as computeCrosscheckConflicts,
  encryptedGroupProblem,
  forwardingUpstreams,
  resolverGroupOf,
} from "@/features/network/references";
import { parseDuration } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import {
  Choice,
  FactList,
  InheritedField,
  InlineEdit,
  Note,
  Section,
  SettingInput,
  State,
  Toggle,
  editMark,
} from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { relativeTime } from "../../console/time";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

interface SettingsDraft {
  resolver?: string | null;
  dnssecEnabled?: boolean;
  dnssecGroup?: string;
  dnssecDedupe?: string;
  dnssecRate?: string;
  dnssecRetention?: string;
  crosscheckEnabled?: boolean;
  crosscheckGroup?: string | null;
}

function formatRetentionInput(duration: string | undefined): string {
  if (!duration) return "";
  const secs = parseDuration(duration);
  if (secs !== null && secs > 0 && secs % 86400 === 0) {
    return `${secs / 86400}d`;
  }
  return duration;
}

function normalizeRetentionPatch(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  return /^\d+$/.test(trimmed) ? `${trimmed}d` : trimmed;
}

function outcomeTone(outcome: string): string {
  if (outcome === "secure") return "green";
  if (outcome === "bogus") return "red";
  if (outcome === "indeterminate") return "amber";
  return "gray";
}

function CrosscheckPausedBanner({
  conflicts,
  pauseAlert,
  go,
}: {
  conflicts: CrosscheckConflict[];
  pauseAlert: Alert | undefined;
  go: Go;
}) {
  return (
    <Note
      severity="warning"
      title="Independent checks paused"
      action={
        pauseAlert ? (
          <a className="text-link" {...go.link("alerts", String(pauseAlert.id))}>
            Open alert <ArrowUpRight size={14} />
          </a>
        ) : undefined
      }
    >
      <p>
        Device DNS and the configured independent group currently share a provider. Ordinary DNS and DNSSEC auditing
        continue running; independent checks resume automatically once the providers are separate.
      </p>
      {conflicts.length > 0 && (
        <ul>
          {conflicts.map((c) => (
            <li key={`${c.upstream}:${c.forwarding_upstream}:${c.code}`}>
              {escapeControl(c.message || c.detail)}
            </li>
          ))}
        </ul>
      )}
    </Note>
  );
}

function SettingsConflictNote({
  conflict,
  saving,
  onReload,
  onOverwrite,
}: {
  conflict: StaleSettings;
  saving: boolean;
  onReload: () => void;
  onOverwrite: () => void;
}) {
  return (
    <div role="alert">
      <Note severity="warning" title="Settings changed elsewhere">
        <p>{conflict.message}</p>
        <div className="live-conflict-actions">
          <button type="button" className="action secondary" onClick={onReload}>
            Reload settings
          </button>
          <button type="button" className="action primary" disabled={saving} onClick={onOverwrite}>
            Save mine over it
          </button>
        </div>
      </Note>
    </div>
  );
}

function buildSettingsPatch(draft: SettingsDraft): Record<string, unknown> {
  const patch: Record<string, unknown> = {};
  if (draft.resolver !== undefined) {
    patch.resolver = draft.resolver === null ? null : { group: draft.resolver };
  }
  const dnssec: Record<string, unknown> = {};
  if (draft.dnssecEnabled !== undefined) dnssec.audit = { enabled: draft.dnssecEnabled };
  if (draft.dnssecGroup !== undefined) dnssec.group = draft.dnssecGroup;
  if (draft.dnssecDedupe !== undefined) dnssec.dedupe_window = draft.dnssecDedupe.trim();
  if (draft.dnssecRate !== undefined) {
    const parsed = Number(draft.dnssecRate);
    dnssec.max_per_minute = Number.isFinite(parsed) ? parsed : draft.dnssecRate;
  }
  if (Object.keys(dnssec).length > 0) patch.dnssec = dnssec;

  if (draft.dnssecRetention !== undefined) {
    patch.retention = { dnssec_results: normalizeRetentionPatch(draft.dnssecRetention) };
  }

  const crosscheck: Record<string, unknown> = {};
  if (draft.crosscheckEnabled !== undefined) crosscheck.enabled = draft.crosscheckEnabled;
  if (draft.crosscheckGroup !== undefined) crosscheck.group = draft.crosscheckGroup;
  if (Object.keys(crosscheck).length > 0) patch.crosscheck = crosscheck;
  return patch;
}

function DnssecActivityCard() {
  const [outcome, setOutcome] = useState<DnssecOutcomeFilter>("all");
  const queueQuery = useDnssecQueue();
  const resultsQuery = useRecentDnssecResults(outcome, 15);
  const q = queueQuery.data;
  const results: DnssecResult[] = resultsQuery.data?.items ?? [];

  return (
    <section className="live-card">
      <h2>
        <FileCheck size={16} />
        DNSSEC audit activity & history
      </h2>
      {q && (
        <FactList
          rows={[
            { label: "DNSSEC queue", value: fmt(q.depth) },
            { label: "Independent check queue", value: fmt(q.crosscheck_depth) },
            {
              label: "Independent checks",
              value: q.crosscheck_paused ? <State tone="amber">Paused (overlap)</State> : "Ready",
            },
          ]}
        />
      )}
      {queueQuery.error && (
        <Note severity="warning" title="Could not load DNSSEC queue">
          <p>{errorMessage(queueQuery.error)}</p>
        </Note>
      )}
      <Section
        title="Recent validation results"
        action={
          <Choice
            small
            label="Filter DNSSEC outcomes"
            value={outcome}
            options={[
              { value: "all", label: "All outcomes" },
              { value: "bogus", label: "Bogus" },
              { value: "secure", label: "Secure" },
              { value: "insecure", label: "Insecure" },
              { value: "indeterminate", label: "Indeterminate" },
            ]}
            onChange={(v) => setOutcome(v as DnssecOutcomeFilter)}
          />
        }
      >
        {resultsQuery.isPending && <p>Loading DNSSEC results…</p>}
        {resultsQuery.error && (
          <Note severity="warning" title="Could not load DNSSEC results">
            <p>{errorMessage(resultsQuery.error)}</p>
          </Note>
        )}
        {!resultsQuery.isPending && !resultsQuery.error && results.length === 0 && (
          <p>No DNSSEC validation results in the current retention window.</p>
        )}
        {results.length > 0 && (
          <table aria-label="Recent DNSSEC results" className="grid">
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Outcome</th>
                <th>Checked</th>
              </tr>
            </thead>
            <tbody>
              {results.map((r) => (
                <tr key={r.id}>
                  <td>{escapeControl(r.name)}</td>
                  <td>{escapeControl(r.qtype)}</td>
                  <td>
                    <State tone={outcomeTone(r.outcome)}>{escapeControl(r.outcome)}</State>
                  </td>
                  <td>{relativeTime(r.at, undefined, { inline: true })}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
    </section>
  );
}

function LiveSettingsEditor({
  view,
  groups,
  upstreams,
  profiles,
  zones,
  openAlerts,
  go,
}: {
  view: SettingsView;
  groups: UpstreamGroupDef[];
  upstreams: UpstreamDef[];
  profiles: ProfileDef[];
  zones: ForwardZoneDef[];
  openAlerts: Alert[];
  go: Go;
}) {
  const { notify } = useLiveSession();
  const saveSettings = useSaveSettings();
  const [draft, setDraft] = useState<SettingsDraft>({});
  const [editBaseVersion, setEditBaseVersion] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const [conflict, setConflict] = useState<StaleSettings | null>(null);

  const stored = useMemo(() => new Set(view.stored), [view.stored]);
  const forwarding = useMemo(() => forwardingUpstreams(profiles, zones, groups), [profiles, zones, groups]);
  const pauseAlert = openAlerts.find((a) => a.kind === "crosscheck_paused" && a.state === "open");

  const savedResolver = resolverGroupOf(view.settings);
  const currentResolver = draft.resolver !== undefined ? draft.resolver : savedResolver;
  const dnssecEnabled = draft.dnssecEnabled ?? (view.settings.dnssec?.audit?.enabled !== false);
  const dnssecGroup = draft.dnssecGroup ?? (view.settings.dnssec?.group ?? "");
  const dnssecDedupe = draft.dnssecDedupe ?? (view.settings.dnssec?.dedupe_window ?? "24h");
  const dnssecRate = draft.dnssecRate ?? String(view.settings.dnssec?.max_per_minute ?? 120);
  const dnssecRetention = draft.dnssecRetention ?? formatRetentionInput(view.settings.retention?.dnssec_results);
  const crosscheckEnabled = draft.crosscheckEnabled ?? (view.settings.crosscheck?.enabled === true);
  const crosscheckGroup =
    draft.crosscheckGroup !== undefined ? draft.crosscheckGroup : (view.settings.crosscheck?.group ?? null);
  const dirty = Object.keys(draft).length > 0;

  function stage(patch: Partial<SettingsDraft>) {
    setConflict(null);
    setSaveError("");
    setFieldErrors({});
    setDraft((prev) => {
      const next = { ...prev, ...patch };
      if (Object.keys(next).length === 0) setEditBaseVersion(null);
      else if (editBaseVersion === null) setEditBaseVersion(view.version);
      return next;
    });
  }

  function clearDraft() {
    setDraft({});
    setEditBaseVersion(null);
    setFieldErrors({});
    setSaveError("");
    setConflict(null);
  }

  function groupUnavailable(groupId: string, independentOnly: boolean): string | undefined {
    if (!groupId || groupId === "system") return undefined;
    const g = groups.find((x) => x.id === groupId);
    if (!g) return "Group not found";
    const problem = encryptedGroupProblem(g.upstreams ?? [], upstreams);
    if (problem) return problem;
    if (independentOnly) {
      const conflicts = computeCrosscheckConflicts(g.upstreams ?? [], upstreams, forwarding);
      if (conflicts.length > 0) return conflicts[0];
    }
    return undefined;
  }

  async function save(overwrite: boolean) {
    setSaveError("");
    setFieldErrors({});
    setConflict(null);
    const patch = buildSettingsPatch(draft);
    try {
      await saveSettings.mutateAsync({
        patch,
        baseVersion: overwrite ? undefined : (editBaseVersion ?? view.version),
      });
      clearDraft();
      notify("Settings saved");
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      if (mapped.staleSettings) {
        setConflict(mapped.staleSettings);
        return;
      }
      setSaveError(mapped.message);
      throw new Error(mapped.message, { cause: e });
    }
  }

  const groupOptions = groups.map((g) => ({ value: g.id ?? "", label: escapeControl(g.name || g.id || "") }));

  return (
    <InlineEdit
      dirty={dirty}
      error={saveError}
      cancel={clearDraft}
      apply={() => save(false)}
      footerNote={
        conflict && (
          <SettingsConflictNote
            conflict={conflict}
            saving={saveSettings.isPending}
            onReload={clearDraft}
            onOverwrite={() => {
              void save(true).catch((err: unknown) => {
                setSaveError(err instanceof Error ? err.message : String(err));
              });
            }}
          />
        )
      }
    >
      <section className="live-card">
        <h2>
          <Globe size={16} />
          Core DNS
        </h2>
        <InheritedField
          inline
          label="Resolve service hostnames"
          description="Applies only to direct connections for feeds, SQS queues and HTTP lookup providers. For proxied requests, the proxy resolves the hostname. Core never falls back silently to system DNS."
          reset={stored.has("resolver") || draft.resolver !== undefined ? () => stage({ resolver: null }) : undefined}
        >
          <Choice
            label="Resolve service hostnames"
            value={currentResolver ?? "system"}
            options={[{ value: "system", label: "Use system DNS" }, ...groupOptions]}
            unavailable={(id) => groupUnavailable(id, false)}
            edited={draft.resolver !== undefined}
            onChange={(v) => stage({ resolver: v === "system" ? null : v })}
          />
        </InheritedField>
        {fieldErrors["resolver.group"] && (
          <span className="field-error" role="alert">{fieldErrors["resolver.group"]}</span>
        )}
      </section>

      <section className="live-card">
        <h2>
          <FileCheck size={16} />
          DNSSEC audit
        </h2>
        <Toggle
          label="Enable DNSSEC audit"
          help="Core validates DNSSEC signatures asynchronously after the client receives its answer."
          value={dnssecEnabled}
          edited={draft.dnssecEnabled !== undefined}
          onChange={(v) => stage({ dnssecEnabled: v })}
        />
        <InheritedField inline label="Audit upstream group">
          <Choice
            label="Audit upstream group"
            value={dnssecGroup}
            options={groupOptions}
            unavailable={(id) => groupUnavailable(id, false)}
            edited={draft.dnssecGroup !== undefined}
            onChange={(v) => stage({ dnssecGroup: v })}
          />
        </InheritedField>
        {fieldErrors["dnssec.group"] && (
          <span className="field-error" role="alert">{fieldErrors["dnssec.group"]}</span>
        )}
        <InheritedField
          inline
          label="Audit repeat interval"
          help="How long Core reuses a DNSSEC check for the same answer (1m to 30d, e.g. 24h)."
        >
          <SettingInput
            aria-label="Audit repeat interval"
            value={dnssecDedupe}
            {...editMark(draft.dnssecDedupe !== undefined)}
            onChange={(e) => stage({ dnssecDedupe: e.target.value })}
          />
        </InheritedField>
        {fieldErrors["dnssec.dedupe_window"] && (
          <span className="field-error" role="alert">{fieldErrors["dnssec.dedupe_window"]}</span>
        )}
        <InheritedField inline label="Checks per minute">
          <SettingInput
            aria-label="Checks per minute"
            type="number"
            min={1}
            max={100000}
            value={dnssecRate}
            {...editMark(draft.dnssecRate !== undefined)}
            onChange={(e) => stage({ dnssecRate: e.target.value })}
          />
        </InheritedField>
        {fieldErrors["dnssec.max_per_minute"] && (
          <span className="field-error" role="alert">{fieldErrors["dnssec.max_per_minute"]}</span>
        )}
        <InheritedField
          inline
          label="DNSSEC history retention"
          help="How long Core retains DNSSEC audit results (e.g. 30d, 1w, 36h)."
        >
          <SettingInput
            aria-label="DNSSEC history retention"
            placeholder="30d"
            value={dnssecRetention}
            {...editMark(draft.dnssecRetention !== undefined)}
            onChange={(e) => stage({ dnssecRetention: e.target.value })}
          />
        </InheritedField>
        {fieldErrors["retention.dnssec_results"] && (
          <span className="field-error" role="alert">{fieldErrors["retention.dnssec_results"]}</span>
        )}
      </section>

      <section className="live-card">
        <h2>
          <SearchCheck size={16} />
          Independent DNS check
        </h2>
        <Toggle
          label="Cross-check unsigned answers"
          help="Off by default. When enabled, Core asks an independent encrypted group in the background for unsigned missing or block-page answers."
          value={crosscheckEnabled}
          edited={draft.crosscheckEnabled !== undefined}
          onChange={(v) => stage({ crosscheckEnabled: v })}
        />
        <InheritedField
          inline
          label="Independent upstream group"
          description="Must be encrypted, reachable from Core, and independent of all forwarding upstreams."
        >
          <Choice
            label="Independent upstream group"
            inherited="Select an independent group"
            value={crosscheckGroup ?? ""}
            options={groupOptions}
            unavailable={(id) =>
              view.crosscheck_paused && id === view.settings.crosscheck?.group ? undefined : groupUnavailable(id, true)
            }
            edited={draft.crosscheckGroup !== undefined}
            onChange={(v) => stage({ crosscheckGroup: v || null })}
          />
        </InheritedField>
        {fieldErrors["crosscheck.group"] && (
          <span className="field-error" role="alert">{fieldErrors["crosscheck.group"]}</span>
        )}
        {view.crosscheck_paused && (
          <CrosscheckPausedBanner
            conflicts={view.crosscheck_conflicts}
            pauseAlert={pauseAlert}
            go={go}
          />
        )}
      </section>
    </InlineEdit>
  );
}

export function LiveSettingsPage({ go }: { go: Go }) {
  const settingsQuery = useSettings();
  const groupsQuery = useEntities("upstream-groups");
  const upstreamsQuery = useEntities("upstreams");
  const profilesQuery = useEntities("profiles");
  const zonesQuery = useEntities("forward-zones");
  const openAlertsQuery = useOpenAlerts();

  if (settingsQuery.isPending) {
    return (
      <div className="live-scroll">
        <p>Loading settings from Core…</p>
      </div>
    );
  }

  if (settingsQuery.isError) {
    return (
      <div className="live-scroll">
        <Note severity="critical" title="Could not load settings">
          <p>{errorMessage(settingsQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void settingsQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      </div>
    );
  }

  return (
    <div className="live-scroll">
      <div className="live-settings-stack">
        <LiveSettingsEditor
          view={settingsQuery.data}
          groups={groupsQuery.data ?? []}
          upstreams={upstreamsQuery.data ?? []}
          profiles={profilesQuery.data ?? []}
          zones={zonesQuery.data ?? []}
          openAlerts={openAlertsQuery.data ?? []}
          go={go}
        />
        <DnssecActivityCard />
      </div>
    </div>
  );
}
