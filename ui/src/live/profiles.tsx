import { useMemo, useRef, useState, type ReactNode } from "react";
import { ArrowUpRight, Copy, FlaskConical, Layers, MonitorSmartphone, Network, Plus, Route, ShieldCheck, Radar, X } from "lucide-react";
import { ApiError, StaleEntity, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { useSettings } from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useDeleteEntity, useEntities, useProfileResolved, useSaveEntity } from "@/api/queries/entities";
import { useProfileLookupScopes } from "@/api/queries/lookups";
import { useLogTotals, useProfileReach } from "@/api/queries/telemetry";
import { useControllerStatus, useKnownDevices, useUnifiProfileUsage } from "@/api/queries/unifi";
import type {
  BundleDef,
  FeedDef,
  ForwardZoneDef,
  Issue,
  LookupProviderDef,
  Outcome,
  ProfileDef,
  ProfileUsage,
  ResolvedView,
  UpstreamGroupDef,
} from "@/api/types";
import { encryptedDns } from "@/features/network/edge-dns";
import { mergeIntents, overlapsOf, sameJson } from "@/features/lists/inherit";
import { withValueAt } from "@/features/lists/value";
import {
  COLOURS,
  PROFILE_LAYERS,
  bodyOf,
  copyOf,
  inheritIn,
  inheritedValues,
  nextColour,
  overridesOf,
  profileWarnings,
  replacedLine,
  syncScopesNaming,
  validateProfile,
  valuesOf,
  withOverride,
  withoutSystem,
  type Attachment,
  type ProfileColour,
  type ProfileValues,
} from "@/features/profiles/model";
import { metricsRangeParams } from "@/features/status/metrics";
import { assignmentReason } from "@/features/unifi/reasons";
import { parseDuration } from "@/lib/format";
import { isProfileId, profileIdFromName } from "@/lib/ids";
import { deepEqual } from "@/lib/merge";
import {
  BLOCK_RESPONSE,
  LOOKUP_TIMING,
  PRIVATE_REVERSE,
  PROFILE_COLOUR,
  QUERY_LOG,
  RESPONSE_CHECKS,
  ZONE_FALLBACK,
  label as termLabel,
} from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  Action,
  Choice,
  FactList,
  Identity,
  InlineEdit,
  LinkRow,
  ListSearch,
  Note,
  Panels,
  Section,
  SettingInput,
  SettingLabel,
  State,
  type Dependency,
} from "../../console/primitives";
import { CREATE_ID, fmt, lowerLabel, pages, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { timestamp } from "../../console/time";
import { rangeLabel, type TimeSpan } from "../../console/time-span";
import { LiveDecisionSummary, LiveTopDomainsSection, scopedQueriesFilters } from "./edge-telemetry";
import { shouldSelectLiveRow } from "./helpers";
import { NestedCreateDialog } from "./nested-create";
import { encodeNetworkKey } from "./networks";
import { ProfileCheckName } from "./profile-check";
import {
  ProfileDnsRenameNote,
  ProfileEncryptedDnsSection,
  type ProfileEncryptedDnsContext,
} from "./profile-encrypted-dns";
import {
  EffectiveLookupScopeSummary,
  OrderedBundleField,
  ProfileDnsPolicySections,
  ProfileLookupProvidersField,
  ProfileTrialBundlesField,
  ResourceReadNote,
  isResourceConfirmed,
  type ProfileLookupScopesContext,
  type ResourceReadState,
} from "./profile-policy";
import { useLiveSession } from "./provider";
import { ReadErrorNote } from "./read-note";
import {
  SINGLE_SWITCH_ON_POLICY,
  formatAllowDurationCompact,
  formatAllowDurationLabel,
  parseProfileTemporaryAllowPolicy,
} from "./temporary-allow";
import { ClippedRangeNote, RangeErrorNote } from "./time-range";
import { LiveBundleTrialCard, type TrialRevisionSync } from "./trials";
import {
  indexKnownDevicesByMac,
  profileMemberTarget,
  resolveUniqueKnownDeviceByMac,
  type KnownDevicesByMac,
  type UniqueDeviceResolution,
} from "./unifi-identity";
import { mapWriteError } from "./write-feedback";

const MAX_ALLOW_S = 72 * 3600;
const MIN_ALLOW_S = 60;

const LEAF_ERROR_KEYS: Record<string, readonly string[]> = {
  ttl: ["ttl", "ttl.min", "ttl.max"],
  block_response: [
    "block_response",
    "block_response.type",
    "block_response.ipv4",
    "block_response.ipv6",
    "block_response.ttl",
  ],
  temporary_allows: [
    "temporary_allows",
    "temporary_allows.self_service",
    "temporary_allows.ips",
    "temporary_allows.max_duration",
  ],
};

function errorKeysForPolicy(path: string): readonly string[] {
  const top = path.split(".")[0] ?? path;
  return LEAF_ERROR_KEYS[top] ?? [path, top];
}

function trimTrailingHyphens(value: string): string {
  let end = value.length;
  while (end > 0 && value.codePointAt(end - 1) === 45) end -= 1;
  return value.slice(0, end);
}

function normalizeProfileForSubmit(
  activeValues: ProfileValues,
  initialValues: ProfileValues,
  isNew: boolean,
): ProfileValues {
  const finalId = (isNew ? activeValues.id : initialValues.id).trim().toLowerCase();
  const trimmedName = activeValues.name.trim();
  const trimmedDns = (activeValues.dns_name.trim() || (isNew ? finalId : "")).toLowerCase();
  const rawDuration = (activeValues.temporary_allows.max_duration ?? "").trim();
  return {
    ...activeValues,
    id: finalId,
    name: trimmedName,
    dns_name: trimmedDns,
    temporary_allows: {
      ...activeValues.temporary_allows,
      max_duration: rawDuration === "0" ? "0s" : rawDuration,
    },
  };
}

interface ProfileConflictState {
  message: string;
  overlapLines: string[];
  hasCurrent: boolean;
}

function formatConflictOverlaps(
  current: ResolvedView,
  baseStored: unknown,
  mineBody: ProfileDef,
  mineValues: ProfileValues,
): string[] {
  if (!isPlainObject(current.stored)) return [];
  const currentStored = withoutSystem(current.stored);
  const paths = overlapsOf(baseStored, mineBody, currentStored, PROFILE_LAYERS);
  if (paths.length === 0) return [];
  const theirsEffective = isPlainObject(current.effective)
    ? (current.effective as Partial<ProfileDef>)
    : (currentStored as Partial<ProfileDef>);
  const theirsValues = valuesOf(theirsEffective, overridesOf(currentStored));
  return paths.map((path) => replacedLine(path, mineValues, theirsValues));
}

function collectLookupIssueFields(
  issues: readonly Issue[] | undefined,
  baseFields: Record<string, string>,
): Record<string, string> {
  const fields: Record<string, string> = { ...baseFields };
  for (const issue of issues ?? []) {
    if (issue.severity !== "error") continue;
    const isLookupIssue =
      issue.entity === "lookup_provider" && (issue.field === "proxy" || issue.field === "config.servers");
    if (isLookupIssue) {
      fields.lookup_providers = fields.lookup_providers
        ? `${fields.lookup_providers} ${issue.message}`
        : issue.message;
    } else if (issue.entity === "upstream_group" && issue.field === "proxy" && !fields.upstream_group && !fields.lookup_providers) {
      fields.lookup_providers = issue.message;
    }
  }
  return fields;
}

function mapProfileSaveFailure(
  e: unknown,
  ctx: {
    isNew: boolean;
    baseStored: unknown;
    mineBody: ProfileDef;
    mineValues: ProfileValues;
  },
): {
  conflict?: ProfileConflictState;
  fields?: Record<string, string>;
  message: string;
} {
  const fb = mapWriteError(e);
  if (fb.datasetReplaced) return { message: fb.message };
  if (ctx.isNew && e instanceof ApiError && e.status === 409) {
    return { fields: { id: fb.message }, message: fb.message };
  }
  if (e instanceof StaleEntity) {
    const current = e.current as ResolvedView | undefined;
    const overlapLines = current
      ? formatConflictOverlaps(current, ctx.baseStored, ctx.mineBody, ctx.mineValues)
      : [];
    const message = errorMessage(e);
    return {
      conflict: { message, overlapLines, hasCurrent: Boolean(current && isPlainObject(current.stored)) },
      message,
    };
  }
  if (!ctx.isNew && e instanceof ApiError && e.status === 409 && e.code === "intent_changed") {
    return { conflict: { message: fb.message, overlapLines: [], hasCurrent: false }, message: fb.message };
  }
  const fields = collectLookupIssueFields(fb.issues, fb.fields);
  return {
    fields: Object.keys(fields).length > 0 ? fields : undefined,
    message: fb.message,
  };
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function validateMaxDuration(raw: string | null): string | null {
  const trimmed = (raw ?? "").trim();
  if (trimmed === "0" || trimmed === "0s") return null;
  const s = parseDuration(trimmed);
  if (s == null || !Number.isFinite(s)) {
    return "Enter a duration like 1m, 1h, 1d, 72h, or 0 to deny.";
  }
  if (s > 0 && s < MIN_ALLOW_S) return "Minimum non-zero temporary allow duration is 1 minute (1m).";
  if (s > MAX_ALLOW_S) return "Maximum temporary allow duration is 72 hours (72h).";
  return null;
}

function uniqueProfileId(baseSlug: string, existing: readonly ProfileDef[]): string {
  const takenIds = new Set(existing.map((p) => (p.id ?? "").toLowerCase()));
  const takenDns = new Set(existing.map((p) => (p.dns_name ?? p.id ?? "").toLowerCase()));
  const seed = isProfileId(baseSlug) ? baseSlug : "profile-copy";
  if (!takenIds.has(seed) && !takenDns.has(seed)) return seed;
  for (let n = 2; n < 1000; n += 1) {
    const suffix = `-${n}`;
    const prefix = trimTrailingHyphens(seed.slice(0, Math.max(1, 63 - suffix.length))) || "profile";
    const candidate = `${prefix}${suffix}`;
    if (isProfileId(candidate) && !takenIds.has(candidate) && !takenDns.has(candidate)) {
      return candidate;
    }
  }
  return `${seed.slice(0, 54)}-${Date.now().toString(36).slice(-6)}`;
}

function formatProfileRowQueries(
  isPending: boolean,
  hasError: boolean,
  hasData: boolean,
  truncatedTopProfiles: boolean,
  count: number | undefined,
): string {
  if (isPending) return "…";
  if (hasError && !hasData) return "—";
  if (count !== undefined) return fmt(count);
  return truncatedTopProfiles ? "—" : "0";
}

function formatOptionalMetric(value: number | undefined, isPending: boolean): string {
  if (value !== undefined) return fmt(value);
  return isPending ? "…" : "—";
}

function formatBlockResponseSummary(br: ProfileValues["block_response"]): string {
  const label = termLabel(BLOCK_RESPONSE, br.type);
  const ttl = br.ttl ?? 0;
  if (br.type === "custom_ip") {
    const addrs = [br.ipv4, br.ipv6].filter((a): a is string => Boolean(a)).map(escapeControl);
    return addrs.length > 0 ? `${label} (${addrs.join(", ")}) · ${ttl}s` : `${label} · ${ttl}s`;
  }
  return `${label} · ${ttl}s`;
}

function formatProfileRowAssignments(
  isPending: boolean,
  hasError: boolean,
  hasData: boolean,
  usage: ProfileUsage | undefined,
): string {
  if (isPending && !hasData) return "…";
  if (hasError && !hasData) return "Unknown";
  const netCount = usage?.bindings.length ?? 0;
  const memCount = usage?.members.length ?? 0;
  const label = netCount > 0 || memCount > 0 ? `${fmt(netCount)} net · ${fmt(memCount)} dev` : "Unused";
  return hasError ? `${label} (stale)` : label;
}

function resolveProfileColour(raw: string | null | undefined): { colour: ProfileColour; label: string } {
  const candidate = raw && Object.hasOwn(PROFILE_COLOUR, raw) ? (raw as ProfileColour) : "teal";
  return { colour: candidate, label: PROFILE_COLOUR[candidate].label };
}

function ProfilesTableRow({
  profile,
  selected,
  queryCount,
  groupLabel,
  assignmentLabel,
  rowLink,
  selectRow,
}: Readonly<{
  profile: ProfileDef;
  selected: boolean;
  queryCount: string;
  groupLabel: string;
  assignmentLabel: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
}>) {
  const id = profile.id ?? "";
  const { colour, label: colourLabel } = resolveProfileColour(profile.colour);
  const allowPolicy = parseProfileTemporaryAllowPolicy(profile.temporary_allows);
  const allowDuration = formatAllowDurationCompact(allowPolicy.maxDurationS);
  let allowLabel = "Off";
  if (allowPolicy.isStandardSingleSwitch) {
    allowLabel = "Up to 72h";
  } else if (allowPolicy.enabled) {
    allowLabel = allowPolicy.ips ? `Up to ${allowDuration}` : `Up to ${allowDuration} (names only)`;
  }
  return (
    <tr
      aria-selected={selected || undefined}
      onClick={(event) => {
        if (shouldSelectLiveRow(event)) selectRow(id);
      }}
    >
      <td>
        <span className="row">
          <a className="row-link" {...rowLink(id)}>
            <ShieldCheck size={16} />
            <span className={`profile ${colour}`}>{escapeControl(profile.name || id)}</span>
          </a>
          <small className="muted">{colourLabel}</small>
        </span>
      </td>
      <td className="col-secondary">
        <code>{escapeControl(id)}</code>
      </td>
      <td>{queryCount}</td>
      <td className="col-secondary">{escapeControl(groupLabel)}</td>
      <td className="col-secondary">
        <State tone={allowPolicy.enabled ? "green" : "gray"}>{allowLabel}</State>
      </td>
      <td className="col-secondary">{assignmentLabel}</td>
    </tr>
  );
}

function formatProfilesFooter(
  shown: number,
  total: number,
  activeCount: number,
  truncated: boolean,
  range: TimeSpan,
): string {
  const countPart = shown === total ? fmt(shown) : `${fmt(shown)} of ${fmt(total)}`;
  const noun = total === 1 ? "profile" : "profiles";
  const activePart = `${fmt(activeCount)}${truncated ? "+" : ""}`;
  return `Showing ${countPart} ${noun} (${activePart} active in ${rangeLabel(range)})`;
}

function matchesProfileSearch(p: ProfileDef, needle: string, groupName: string): boolean {
  if (!needle) return true;
  const { label: colourLabel } = resolveProfileColour(p.colour);
  return [p.id, p.name, p.dns_name, p.upstream_group, groupName, colourLabel]
    .filter((v): v is string => typeof v === "string")
    .some((v) => v.toLowerCase().includes(needle));
}

export function LiveProfilesPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  onSearchChange,
  range,
  onRangeChange,
  go,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
}>) {
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const profilesQuery = useEntities("profiles");
  const groupsQuery = useEntities("upstream-groups");
  useControllerStatus();
  const usageQuery = useUnifiProfileUsage();
  const totalsQuery = useLogTotals({ ...rangeParams, most: true }, { keepPrevious: Boolean(range.hours) });
  const profiles = useMemo(() => profilesQuery.data ?? [], [profilesQuery.data]);
  const groupNames = useMemo(
    () => new Map((groupsQuery.data ?? []).map((g) => [g.id ?? "", g.name || g.id || ""])),
    [groupsQuery.data],
  );
  const usageByProfile = useMemo(
    () => new Map((usageQuery.data ?? []).map((u) => [u.profile, u])),
    [usageQuery.data],
  );
  const topProfiles = useMemo(() => totalsQuery.data?.most?.profiles ?? [], [totalsQuery.data?.most?.profiles]);
  const truncatedTopProfiles = topProfiles.length >= 100;
  const partialTotals = Boolean(totalsQuery.data && !totalsQuery.data.complete);
  const countsByProfile = useMemo(() => {
    const map = new Map<string, number>();
    for (const item of topProfiles) map.set(item.key, item.count);
    return map;
  }, [topProfiles]);

  const needle = search.trim().toLowerCase();
  const visible = useMemo(
    () =>
      profiles.filter((p) => {
        const gName = p.upstream_group ? (groupNames.get(p.upstream_group) ?? "") : "";
        return matchesProfileSearch(p, needle, gName);
      }),
    [profiles, needle, groupNames],
  );
  const activeCount = profiles.filter((p) => (countsByProfile.get(p.id ?? "") ?? 0) > 0).length;
  const emptyText = profiles.length === 0 ? "No profiles configured." : "No matching profiles.";

  return (
    <>
      <div className="log-tools">
        <ListSearch
          label={"Search " + lowerLabel(pages.profiles)}
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
        <button type="button" className="action primary" onClick={() => go("profiles", CREATE_ID)}>
          <Plus size={15} /> New profile
        </button>
      </div>

      {profilesQuery.error && (
        <div className="log-gap" role="alert">
          <RangeErrorNote
            error={profilesQuery.error}
            title="Could not load profiles"
            onRetry={() => void profilesQuery.refetch()}
            onResetRange={onRangeChange}
          />
        </div>
      )}
      {totalsQuery.error && !profilesQuery.error && (
        <div className="log-gap">
          <RangeErrorNote
            error={totalsQuery.error}
            title="Could not load profile activity totals"
            onRetry={() => void totalsQuery.refetch()}
            onResetRange={onRangeChange}
          />
        </div>
      )}
      {usageQuery.error && !profilesQuery.error && (
        <div className="log-gap" role="alert">
          <ReadErrorNote
            title={
              usageQuery.data !== undefined
                ? "Could not refresh profile assignments"
                : "Could not load profile assignments"
            }
            prefix={usageQuery.data !== undefined ? "Showing last loaded assignments. " : undefined}
            error={usageQuery.error}
            retrying={usageQuery.isFetching}
            onRetry={() => void usageQuery.refetch()}
          />
        </div>
      )}
      {truncatedTopProfiles && (
        <div className="log-gap">
          <Note title="Showing top 100 active profiles">
            <p>Query counts are available for the top 100 active profiles; open any profile to inspect its exact totals.</p>
          </Note>
        </div>
      )}
      {partialTotals && totalsQuery.data && (
        <div className="log-gap">
          <Note severity="warning" title="Partial profile activity">
            <p>
              Core reached its 74-partition query log limit; active profile counts reflect queries from{" "}
              {timestamp(totalsQuery.data.from)}.
            </p>
          </Note>
        </div>
      )}

      <div className="grid-scroll">
        <table aria-label="Profiles" className="grid profiles">
          <thead>
            <tr>
              <th>Profile</th>
              <th className="col-secondary">ID</th>
              <th>Queries ({rangeLabel(range)})</th>
              <th className="col-secondary">Upstream group</th>
              <th className="col-secondary">Temporary allows</th>
              <th className="col-secondary">Assignments</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((p) => {
              const id = p.id ?? "";
              const groupLabel = p.upstream_group
                ? (groupNames.get(p.upstream_group) ?? p.upstream_group)
                : "—";
              return (
                <ProfilesTableRow
                  key={id}
                  profile={p}
                  selected={selectedId === id}
                  queryCount={formatProfileRowQueries(
                    totalsQuery.isPending,
                    Boolean(totalsQuery.error),
                    Boolean(totalsQuery.data),
                    truncatedTopProfiles,
                    countsByProfile.get(id),
                  )}
                  groupLabel={groupLabel}
                  assignmentLabel={formatProfileRowAssignments(
                    usageQuery.isPending,
                    Boolean(usageQuery.error),
                    usageQuery.data !== undefined,
                    usageByProfile.get(id),
                  )}
                  rowLink={rowLink}
                  selectRow={selectRow}
                />
              );
            })}
          </tbody>
        </table>
        {profilesQuery.isPending && <p className="log-empty">Loading profiles…</p>}
        {!profilesQuery.isPending && !profilesQuery.error && visible.length === 0 && (
          <p className="log-empty">{emptyText}</p>
        )}
      </div>
      <footer className="live-pager">
        <output>
          {formatProfilesFooter(
            visible.length,
            profiles.length,
            activeCount,
            truncatedTopProfiles || partialTotals,
            range,
          )}
        </output>
      </footer>
    </>
  );
}

type ProfileControllerObject = ProfileUsage["objects"][number];

function controllerObjectStateMeta(state: ProfileControllerObject["state"]): { label: string; tone: string } {
  if (state === "duplicated") return { label: "Duplicated", tone: "red" };
  if (state === "unsupported") return { label: "Unsupported", tone: "amber" };
  if (state === "missing") return { label: "Missing", tone: "amber" };
  return { label: "Ready", tone: "green" };
}

function ProfileControllerObjectsSection({
  profileId,
  objects,
}: Readonly<{
  profileId: string;
  objects: readonly ProfileControllerObject[];
}>) {
  if (objects.length === 0) return null;
  const safeId = escapeControl(profileId);
  return (
    <Section title="Controller objects">
      <Note severity="warning" title="Controller object issues detected">
        <p>
          Some UniFi client groups or device tags for this profile are missing, duplicated, or unsupported on a
          connected controller.
        </p>
      </Note>
      <FactList
        rows={objects.map((o) => {
          const kindLabel = o.kind === "device_tag" ? "Device tag" : "Client group";
          const roleName = o.role === "allow" ? `Picket:Allow:${safeId}` : `Picket:Default:${safeId}`;
          const st = controllerObjectStateMeta(o.state);
          return {
            key: `${o.edge}:${o.kind}:${o.role}`,
            label: `${escapeControl(o.edge)} · ${kindLabel}`,
            value: (
              <span className="row">
                <code>{roleName}</code>
                <State tone={st.tone}>{st.label}</State>
              </span>
            ),
          };
        })}
      />
    </Section>
  );
}

function ProfileAssignmentsPanel({
  profileId,
  usage,
  isPending,
  isFetching,
  hasData,
  error,
  onRetry,
  go,
}: Readonly<{
  profileId: string;
  usage: ProfileUsage | undefined;
  isPending: boolean;
  isFetching: boolean;
  hasData: boolean;
  error: unknown;
  onRetry: () => void;
  go: Go;
}>) {
  if (isPending && !hasData) {
    return (
      <Section title="Assignments">
        <p>Loading profile assignments…</p>
      </Section>
    );
  }
  if (error && !hasData) {
    return (
      <Section title="Assignments">
        <ReadErrorNote
          title="Could not load profile assignments"
          error={error}
          retrying={isFetching}
          onRetry={onRetry}
        />
      </Section>
    );
  }
  const stale = Boolean(error && hasData);
  const staleNote = stale ? (
    <ReadErrorNote
      title="Showing last loaded assignments"
      prefix="Could not refresh profile assignments: "
      error={error}
      retrying={isFetching}
      onRetry={onRetry}
    />
  ) : null;
  const nonReadyObjects = (usage?.objects ?? []).filter((o) => o.state !== "ready");
  const hasBindingsOrMembers = Boolean(usage && (usage.bindings.length > 0 || usage.members.length > 0));

  if (!usage || (!hasBindingsOrMembers && nonReadyObjects.length === 0)) {
    return (
      <Section title="Assignments">
        {staleNote}
        <p>
          {stale
            ? "No UniFi networks, clients or devices were listed in the last loaded assignments."
            : "No UniFi networks, clients or devices currently reference this profile."}
        </p>
      </Section>
    );
  }
  return (
    <>
      {staleNote}
      <ProfileControllerObjectsSection profileId={profileId} objects={nonReadyObjects} />
      {!hasBindingsOrMembers && (
        <Section title="Assignments">
          <p>
            {stale
              ? "No UniFi networks, clients or devices were listed in the last loaded assignments."
              : "No UniFi networks, clients or devices currently reference this profile."}
          </p>
        </Section>
      )}
      {usage.bindings.length > 0 && (
        <Section title="Networks">
          {usage.bindings.map((b) => (
            <LinkRow
              key={b.id}
              go={go}
              page="networks"
              id={encodeNetworkKey(b.edge, b.object)}
              label={escapeControl(b.name || b.name_at_bind || b.object)}
              meta={`${escapeControl(b.edge)} · ${b.additional ? "Additional (named)" : "Default"}`}
              icon={<Network size={16} />}
            />
          ))}
        </Section>
      )}
      {usage.members.length > 0 && (
        <Section title="Clients and UniFi devices">
          {usage.members.map((m) => {
            const target = profileMemberTarget(m);
            return (
              <LinkRow
                key={`${m.edge}:${m.kind}:${m.id ?? ""}:${m.mac.toLowerCase()}:${m.role}`}
                go={go}
                page={target.page}
                id={target.id}
                label={escapeControl(m.name || m.mac)}
                meta={`${escapeControl(m.edge)} · ${escapeControl(m.role)}`}
                icon={<MonitorSmartphone size={16} />}
              />
            );
          })}
        </Section>
      )}
    </>
  );
}

function buildProfilePayload(
  values: ProfileValues,
  savedProfile: ProfileDef | undefined,
): ProfileDef {
  const rawBody = bodyOf(values, savedProfile);
  if (rawBody.block_response && rawBody.block_response.type !== "custom_ip") {
    rawBody.block_response = {
      type: rawBody.block_response.type,
      ttl: rawBody.block_response.ttl,
    };
  }
  return rawBody;
}

function validateProfileSubmission(
  values: ProfileValues,
  options: {
    isNew: boolean;
    existingProfiles: readonly ProfileDef[];
    providers: readonly LookupProviderDef[];
  },
): Record<string, string> {
  const otherProfiles = options.existingProfiles.filter((p) => p.id !== values.id);
  const errs = validateProfile(values, {
    creating: options.isNew,
    existingIds: options.existingProfiles.map((p) => p.id ?? "").filter(Boolean),
    existingDnsNames: otherProfiles.map((p) => p.dns_name ?? p.id ?? "").filter(Boolean),
  });
  if (options.isNew && (values.id === "none" || values.id.endsWith("-all"))) {
    errs.id = "The profile ID 'none' and IDs ending in '-all' are reserved.";
  }
  if (options.isNew && errs.id && values.dns_name === values.id && errs.dns_name) {
    Reflect.deleteProperty(errs, "dns_name");
  }
  if (!errs.trial_bundles) {
    for (const bid of values.trial_bundles) {
      const scopes = syncScopesNaming(bid, values, options.providers);
      if (scopes.length > 0) {
        errs.trial_bundles = `${escapeControl(bid)} is in the scope of before-answering lookup ${scopes.map(escapeControl).join(", ")} and cannot be on trial.`;
        break;
      }
    }
  }
  const durErr = validateMaxDuration(values.temporary_allows.max_duration);
  if (durErr) errs["temporary_allows.max_duration"] = durErr;
  return errs;
}

async function composeProfileUpdate(
  finalId: string,
  mineBody: ProfileDef,
  baseRevision: string | null,
  baseStored: unknown,
  forceOverwrite: boolean,
) {
  const current = await unwrap(
    client.GET("/api/ui/v1/profiles/{id}/resolved", { params: { path: { id: finalId } } }),
  );
  if (!isPlainObject(current.stored)) {
    throw new Error("Core could not read what this profile sets here, so it was not changed.");
  }
  const currentStored = withoutSystem(current.stored);
  const currentRevision = current.revision ?? null;
  if (
    !forceOverwrite &&
    (!currentRevision || currentRevision !== baseRevision || !sameJson(currentStored, baseStored))
  ) {
    throw new StaleEntity(current);
  }
  const composedBody = forceOverwrite
    ? mergeIntents(baseStored, mineBody, currentStored, PROFILE_LAYERS)
    : mineBody;
  return {
    body: composedBody,
    revision: forceOverwrite ? (currentRevision ?? undefined) : (baseRevision ?? undefined),
  };
}

interface ProfileDraft {
  baseRevision: string | null;
  baseStored: unknown;
  values: ProfileValues;
}

interface DuplicateSeed {
  source: ProfileDef;
  stored: unknown;
}

function formatZoneOptionMeta(zone: ForwardZoneDef, groupName: string): string {
  const parts: string[] = [];
  if (zone.id && zone.id !== zone.zone) parts.push(escapeControl(zone.id));
  if (groupName) parts.push(escapeControl(groupName));
  return parts.join(" · ");
}

export interface ProfileSaveNotice {
  action: "created" | "duplicated" | "saved";
  warnings: Issue[];
}

function extractSaveWarnings(outcome: Partial<Outcome>): Issue[] {
  const seen = new Set<string>();
  const out: Issue[] = [];
  for (const item of outcome.warnings ?? []) {
    if (item.severity !== "warning") continue;
    const message = item.message.trim();
    if (!message) continue;
    const key = message.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ ...item, message });
  }
  return out;
}

function saveNoticeTitle(action: ProfileSaveNotice["action"], count: number): string {
  const plural = count === 1 ? "warning" : "warnings";
  if (action === "created") return `Profile created with ${fmt(count)} ${plural}`;
  if (action === "duplicated") return `Profile duplicated with ${fmt(count)} ${plural}`;
  return `Profile saved with ${fmt(count)} ${plural}`;
}

function ProfileSaveWarningsNote({
  notice,
  onDismiss,
}: Readonly<{
  notice: ProfileSaveNotice;
  onDismiss: () => void;
}>) {
  return (
    <output className="field" aria-live="polite">
      <Note
        severity="warning"
        title={saveNoticeTitle(notice.action, notice.warnings.length)}
        action={
          <button type="button" className="text-link" onClick={onDismiss}>
            Dismiss
          </button>
        }
      >
        {notice.warnings.length === 1 ? (
          <p>{escapeControl(notice.warnings[0]?.message ?? "")}</p>
        ) : (
          <ul className="plain-list">
            {notice.warnings.map((w) => (
              <li key={`${w.code}:${w.field ?? ""}:${w.message}`}>{escapeControl(w.message)}</li>
            ))}
          </ul>
        )}
      </Note>
    </output>
  );
}

function ProfileForwardZonesField({
  forwardZones,
  zones,
  groups,
  zonesStatus,
  fieldError,
  onChange,
  go,
}: Readonly<{
  forwardZones: readonly string[];
  zones: readonly ForwardZoneDef[];
  groups: readonly UpstreamGroupDef[];
  zonesStatus: ResourceReadState;
  fieldError?: string;
  onChange: (next: string[]) => void;
  go: Go;
}>) {
  const confirmed = isResourceConfirmed(zonesStatus);
  const groupNames = useMemo(
    () => new Map(groups.map((g) => [g.id ?? "", g.name || g.id || ""])),
    [groups],
  );
  const loadedZoneIds = useMemo(() => new Set(zones.map((z) => z.id ?? "")), [zones]);
  const missingSelected = useMemo(
    () => Array.from(new Set(forwardZones.filter((zid) => !loadedZoneIds.has(zid)))),
    [forwardZones, loadedZoneIds],
  );

  function addZone(zid: string) {
    onChange(forwardZones.includes(zid) ? [...forwardZones] : [...forwardZones, zid]);
  }

  function removeZone(zid: string) {
    onChange(forwardZones.filter((x) => x !== zid));
  }

  return (
    <fieldset className="field">
      <legend>
        <SettingLabel
          label="Forward zones"
          help="Route matching domains and subdomains to their own upstream groups. Forwarded queries bypass block and allow bundles, lookup providers, and response checks."
        />
      </legend>
      <ResourceReadNote label="forward zones" status={zonesStatus} />
      {confirmed && zones.length === 0 && (
        <p>
          No forward zones configured.{" "}
          <a className="text-link" {...go.link("zones", CREATE_ID)}>
            Create a forward zone
          </a>
        </p>
      )}
      {zones.map((z) => {
        const zid = z.id ?? "";
        if (!zid) return null;
        const checked = forwardZones.includes(zid);
        const groupName = z.group ? (groupNames.get(z.group) ?? z.group) : "";
        const meta = formatZoneOptionMeta(z, groupName);
        return (
          <label key={zid} className="row">
            <input
              type="checkbox"
              checked={checked}
              onChange={(e) => (e.target.checked ? addZone(zid) : removeZone(zid))}
            />
            <span>
              {escapeControl(z.zone || zid)}
              {meta && <small> · {meta}</small>}
            </span>
          </label>
        );
      })}
      {missingSelected.map((zid) => (
        <label key={`missing-${zid}`} className="row">
          <input type="checkbox" checked onChange={() => removeZone(zid)} />
          <span>
            {escapeControl(zid)}
            {confirmed && <small> · Unavailable</small>}
          </span>
        </label>
      ))}
      {fieldError && (
        <span className="field-error" role="alert">
          {fieldError}
        </span>
      )}
    </fieldset>
  );
}

function buildInitialValues(params: {
  isNew: boolean;
  duplicateFrom?: DuplicateSeed;
  effectiveSource: Partial<ProfileDef> | undefined;
  loadedStored: unknown;
  existingProfiles: readonly ProfileDef[];
  groups: readonly UpstreamGroupDef[];
}): ProfileValues {
  const { isNew, duplicateFrom, effectiveSource, loadedStored, existingProfiles, groups } = params;
  if (duplicateFrom) {
    const copied = copyOf(duplicateFrom.source);
    const freshId = uniqueProfileId(copied.id || profileIdFromName(copied.name ?? ""), existingProfiles);
    const overrides = overridesOf(withoutSystem(duplicateFrom.stored));
    return valuesOf(
      {
        ...copied,
        id: freshId,
        dns_name: freshId,
        colour: nextColour(existingProfiles),
        upstream_group: copied.upstream_group || groups[0]?.id || "",
      },
      overrides,
    );
  }
  if (isNew) {
    return valuesOf({
      colour: nextColour(existingProfiles),
      upstream_group: groups[0]?.id ?? "",
    });
  }
  return valuesOf(effectiveSource, overridesOf(loadedStored));
}

function describeBindingState(state: string): string | null {
  switch (state) {
    case "controller_changed":
      return "controller replaced";
    case "no_snapshot":
      return "no inventory read";
    case "object_missing":
      return "network missing";
    case "object_disabled":
      return "network disabled";
    case "needs_network_profile":
      return "needs network default";
    default:
      return null;
  }
}

function ProfileDeleteBindingsNote({
  safeName,
  bindings,
}: Readonly<{
  safeName: string;
  bindings: ProfileUsage["bindings"];
}>) {
  return (
    <Note severity="warning" title="Assigned to networks">
      <p>
        <strong>{safeName}</strong> cannot be deleted while{" "}
        {bindings.length === 1 ? "this network binding" : `these ${fmt(bindings.length)} network bindings`}{" "}
        still reference it. Change or remove them in Networks first:
      </p>
      <ul className="plain-list">
        {bindings.map((b) => {
          const label = escapeControl(b.name || b.name_at_bind || b.object);
          const role = b.additional ? "Additional" : "Default";
          const inactive = b.state === "active" ? null : describeBindingState(b.state);
          return (
            <li key={`${b.edge}:${b.object}:${b.additional ? "add" : "def"}`}>
              <strong>{label}</strong> ({escapeControl(b.edge)} · {role}
              {inactive ? ` · ${inactive}` : ""})
            </li>
          );
        })}
      </ul>
    </Note>
  );
}

function ProfileDeleteDialogBody({
  profileId,
  safeName,
  encryptedDnsCtx,
}: Readonly<{
  profileId: string;
  safeName: string;
  encryptedDnsCtx?: ProfileEncryptedDnsContext;
}>) {
  const usage = encryptedDnsCtx?.usage;
  const usageHasData = encryptedDnsCtx?.usageHasData ?? false;
  const loadingUsage = (encryptedDnsCtx?.usagePending ?? false) && !usageHasData;
  if (loadingUsage) {
    return (
      <p>
        Checking network bindings for <strong>{safeName}</strong> before deletion…
      </p>
    );
  }
  const usageFailed = Boolean(encryptedDnsCtx?.usageError);
  const bindings = usage?.bindings ?? [];
  const blockedByBindings = usageHasData && bindings.length > 0;
  if (usageFailed || blockedByBindings) {
    return (
      <>
        {usageFailed && (
          <ReadErrorNote
            title={usageHasData ? "Could not refresh network bindings" : "Could not check network bindings"}
            prefix={
              usageHasData
                ? "Showing last loaded bindings; retry before deleting this profile. "
                : "Delete is disabled until network dependencies can be checked. "
            }
            error={encryptedDnsCtx?.usageError}
            retrying={encryptedDnsCtx?.usageFetching ?? false}
            onRetry={() => encryptedDnsCtx?.onRetryUsage()}
          />
        )}
        {blockedByBindings && <ProfileDeleteBindingsNote safeName={safeName} bindings={bindings} />}
      </>
    );
  }
  const safeId = escapeControl(profileId);
  const objectsCount = usage?.objects.length ?? 0;
  const membersCount = usage?.members.length ?? 0;
  const objectNoun = objectsCount === 1 ? "object" : "objects";
  const objectsSuffix = objectsCount > 0 ? ` (${fmt(objectsCount)} controller ${objectNoun})` : "";
  const memberNoun = membersCount === 1 ? "client/device" : "clients/devices";
  const membersSuffix =
    membersCount > 0 ? `, removing this profile assignment from ${fmt(membersCount)} ${memberNoun}` : "";
  return (
    <>
      <p>
        Delete <strong>{safeName}</strong> permanently? This cannot be undone.
      </p>
      <p>
        Core will queue removal of managed UniFi client groups and device tags (<code>Picket:Default:{safeId}</code>
        {" and "}
        <code>Picket:Allow:{safeId}</code>) on connected controllers
        {objectsSuffix}
        {membersSuffix}.
      </p>
    </>
  );
}

function ProfileDeleteAction({
  profileId,
  profileName,
  encryptedDnsCtx,
  deleteProfile,
  onDeleted,
}: Readonly<{
  profileId: string;
  profileName: string;
  encryptedDnsCtx?: ProfileEncryptedDnsContext;
  deleteProfile: ReturnType<typeof useDeleteEntity>;
  onDeleted: () => void;
}>) {
  const usageHasData = encryptedDnsCtx?.usageHasData ?? false;
  const loadingUsage = (encryptedDnsCtx?.usagePending ?? false) && !usageHasData;
  const usageFailed = Boolean(encryptedDnsCtx?.usageError);
  const blockedByBindings = usageHasData && (encryptedDnsCtx?.usage?.bindings.length ?? 0) > 0;
  const submitDisabled = loadingUsage || usageFailed || blockedByBindings;
  const safeName = escapeControl(profileName || profileId);

  return (
    <div className="delete-row">
      <Action
        danger
        deletesRecord
        submitDisabled={submitDisabled}
        label="Delete profile"
        title="Delete this profile?"
        submit="Delete profile"
        apply={async () => {
          try {
            await deleteProfile.mutateAsync(profileId);
            onDeleted();
          } catch (e) {
            encryptedDnsCtx?.onRetryUsage();
            throw new Error(mapWriteError(e).message, { cause: e });
          }
        }}
      >
        <ProfileDeleteDialogBody
          profileId={profileId}
          safeName={safeName}
          encryptedDnsCtx={encryptedDnsCtx}
        />
      </Action>
    </div>
  );
}

function ProfileConflictBanner({
  conflict,
  overwriting,
  onReload,
  onOverwrite,
}: Readonly<{
  conflict: ProfileConflictState;
  overwriting: boolean;
  onReload?: () => void;
  onOverwrite: () => void;
}>) {
  return (
    <Note severity="warning" title="Profile changed elsewhere">
      <p>{conflict.message}</p>
      {conflict.overlapLines.length > 0 && (
        <>
          <p>Saving yours over it will replace these overlapping settings:</p>
          <ul className="plain-list">
            {conflict.overlapLines.map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ul>
        </>
      )}
      {conflict.hasCurrent && conflict.overlapLines.length === 0 && (
        <p>Your edits do not overlap with what changed elsewhere; saving yours over it will keep the unrelated changes.</p>
      )}
      <div className="live-banner-actions">
        {onReload && (
          <button
            type="button"
            className="action secondary"
            disabled={overwriting}
            onClick={onReload}
          >
            Reload
          </button>
        )}
        <button
          type="button"
          className="action primary"
          disabled={overwriting}
          onClick={onOverwrite}
        >
          {overwriting ? "Saving…" : "Save mine over it"}
        </button>
      </div>
    </Note>
  );
}

function ProfileEditorForm({
  profile,
  resolved,
  onReloadResolved,
  isNew,
  duplicateFrom,
  existingProfiles,
  groups,
  groupsStatus,
  bundles,
  bundlesStatus,
  zones,
  zonesStatus,
  providers,
  providersStatus,
  lookupScopesCtx,
  encryptedDnsCtx,
  onDuplicate,
  onSaveNotice,
  go,
  dismiss,
}: Readonly<{
  profile: ProfileDef | undefined;
  resolved: ResolvedView | undefined;
  onReloadResolved?: () => void;
  isNew: boolean;
  duplicateFrom?: DuplicateSeed;
  existingProfiles: readonly ProfileDef[];
  groups: readonly UpstreamGroupDef[];
  groupsStatus: ResourceReadState;
  bundles: readonly BundleDef[];
  bundlesStatus: ResourceReadState;
  zones: readonly ForwardZoneDef[];
  zonesStatus: ResourceReadState;
  providers: readonly LookupProviderDef[];
  providersStatus: ResourceReadState;
  lookupScopesCtx?: ProfileLookupScopesContext;
  encryptedDnsCtx?: ProfileEncryptedDnsContext;
  onDuplicate?: () => void;
  onSaveNotice?: (profileId: string, notice: ProfileSaveNotice | null) => void;
  go: Go;
  dismiss: () => void;
}>) {
  const { notify } = useLiveSession();
  const saveProfile = useSaveEntity("profiles");
  const deleteProfile = useDeleteEntity("profiles");
  const hasBeforeAnswerLookup = useMemo(
    () => (profile?.lookup_providers ?? []).some((a) => a.timing === "before_answer"),
    [profile?.lookup_providers],
  );
  const [checkLookupRoutes, setCheckLookupRoutes] = useState(hasBeforeAnswerLookup);
  const routeCheckEnabled = hasBeforeAnswerLookup || checkLookupRoutes;
  const routeUpstreamsQuery = useEntities("upstreams", { enabled: routeCheckEnabled });
  const routeProxiesQuery = useEntities("proxies", { enabled: routeCheckEnabled });
  const routeEdgesQuery = useEdges();

  const effectiveSource = useMemo<Partial<ProfileDef> | undefined>(
    () => (isPlainObject(resolved?.effective) ? resolved.effective : profile),
    [resolved?.effective, profile],
  );
  const loadedStored = useMemo(() => withoutSystem(resolved?.stored), [resolved?.stored]);
  const loadedRevision = resolved?.revision ?? null;
  const defaults = useMemo(() => inheritedValues(resolved), [resolved]);

  const initialValues = useMemo(
    () =>
      buildInitialValues({
        isNew,
        duplicateFrom,
        effectiveSource,
        loadedStored,
        existingProfiles,
        groups,
      }),
    [isNew, duplicateFrom, effectiveSource, loadedStored, existingProfiles, groups],
  );

  const [idTouched, setIdTouched] = useState(false);
  const [dnsTouched, setDnsTouched] = useState(false);
  const [upstreamTouched, setUpstreamTouched] = useState(false);
  const [groupCreateReq, setGroupCreateReq] = useState<Dependency | null>(null);
  const [draft, setDraft] = useState<ProfileDraft | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [conflict, setConflict] = useState<ProfileConflictState | null>(null);
  const [saveError, setSaveError] = useState("");
  const [overwriting, setOverwriting] = useState(false);
  const overwritePendingRef = useRef(false);

  const activeValues = useMemo(() => {
    const base = draft?.values ?? initialValues;
    let effectiveUpstream = base.upstream_group;
    if (!effectiveUpstream && isNew && !upstreamTouched && groups[0]?.id) {
      effectiveUpstream = groups[0].id;
    }
    return effectiveUpstream === base.upstream_group
      ? base
      : { ...base, upstream_group: effectiveUpstream };
  }, [draft, initialValues, isNew, upstreamTouched, groups]);

  const hasChanges = draft !== null && !deepEqual(activeValues, initialValues);
  const dirty = isNew || hasChanges;
  const identityWarnings = useMemo(
    () => profileWarnings(activeValues, isNew ? undefined : initialValues),
    [activeValues, isNew, initialValues],
  );
  const savedDnsName = isNew ? "" : effectiveSource?.dns_name || profile?.id || initialValues.id;

  function clearErrorsFor(keys: readonly string[]) {
    setFieldErrors((prev) => {
      let next = prev;
      for (const k of keys) {
        if (Object.hasOwn(next, k)) {
          if (next === prev) next = { ...prev };
          Reflect.deleteProperty(next, k);
        }
      }
      return next;
    });
  }

  function updateValues(updater: (cur: ProfileValues) => ProfileValues, clearKeys: readonly string[] = []) {
    if (clearKeys.length > 0) clearErrorsFor(clearKeys);
    if (saveError) setSaveError("");
    setDraft((prev) => {
      const base: ProfileDraft = prev ?? {
        baseRevision: loadedRevision,
        baseStored: loadedStored,
        values: activeValues,
      };
      return { ...base, values: updater(base.values) };
    });
  }

  function editPolicy(path: string, nextValue: unknown) {
    updateValues((cur) => withOverride(withValueAt(cur, path, nextValue), path, true), errorKeysForPolicy(path));
  }

  function resetPolicy(path: string) {
    updateValues((cur) => inheritIn(cur, [path], defaults), errorKeysForPolicy(path));
  }

  function toggleTemporaryAllows(enabled: boolean) {
    updateValues((cur) => {
      if (!enabled) {
        return inheritIn(
          cur,
          ["temporary_allows.self_service", "temporary_allows.ips", "temporary_allows.max_duration"],
          defaults,
        );
      }
      let next = withOverride(
        withValueAt(cur, "temporary_allows.self_service", SINGLE_SWITCH_ON_POLICY.self_service),
        "temporary_allows.self_service",
        true,
      );
      next = withOverride(
        withValueAt(next, "temporary_allows.ips", SINGLE_SWITCH_ON_POLICY.ips),
        "temporary_allows.ips",
        true,
      );
      next = withOverride(
        withValueAt(next, "temporary_allows.max_duration", SINGLE_SWITCH_ON_POLICY.max_duration),
        "temporary_allows.max_duration",
        true,
      );
      return next;
    }, errorKeysForPolicy("temporary_allows"));
  }

  function finishSave(finalId: string, action: ProfileSaveNotice["action"], outcome: Outcome, message: string) {
    const warnings = extractSaveWarnings(outcome);
    onSaveNotice?.(finalId, warnings.length > 0 ? { action, warnings } : null);
    setDraft(null);
    setConflict(null);
    notify(message);
    if (action !== "saved") go("profiles", finalId);
  }

  async function savePreparedProfile(
    finalId: string,
    mineBody: ProfileDef,
    baseRevision: string | null,
    baseStored: unknown,
    forceOverwrite: boolean,
  ) {
    if (isNew) {
      const outcome = await saveProfile.mutateAsync({ body: mineBody });
      const action: ProfileSaveNotice["action"] = duplicateFrom ? "duplicated" : "created";
      finishSave(finalId, action, outcome, duplicateFrom ? "Profile duplicated" : "Profile created");
      return;
    }
    if (!forceOverwrite && !baseRevision) {
      throw new Error("Profile revision is unavailable; reload before saving.");
    }
    const outcome = await saveProfile.mutateAsync({
      id: finalId,
      body: mineBody,
      compose: () => composeProfileUpdate(finalId, mineBody, baseRevision, baseStored, forceOverwrite),
    });
    finishSave(finalId, "saved", outcome, "Profile saved");
  }

  async function submit(forceOverwrite = false) {
    setFieldErrors({});
    setSaveError("");
    if (!forceOverwrite) setConflict(null);
    const normalized = normalizeProfileForSubmit(activeValues, initialValues, isNew);
    const errs = validateProfileSubmission(normalized, { isNew, existingProfiles, providers });
    if (Object.keys(errs).length > 0) {
      setFieldErrors(errs);
      throw new Error("Fix the highlighted fields before saving.");
    }

    const baseRevision = draft?.baseRevision ?? loadedRevision;
    const baseStored = draft ? draft.baseStored : loadedStored;
    const mineBody = buildProfilePayload(normalized, isNew ? undefined : effectiveSource);

    try {
      await savePreparedProfile(normalized.id, mineBody, baseRevision, baseStored, forceOverwrite);
    } catch (e) {
      const failure = mapProfileSaveFailure(e, {
        isNew,
        baseStored,
        mineBody,
        mineValues: normalized,
      });
      if (failure.conflict) setConflict(failure.conflict);
      if (failure.fields) setFieldErrors(failure.fields);
      throw new Error(failure.message, { cause: e });
    }
  }

  async function handleOverwrite() {
    if (overwritePendingRef.current) return;
    overwritePendingRef.current = true;
    setOverwriting(true);
    try {
      await submit(true);
    } catch (e) {
      setSaveError(errorMessage(e));
    } finally {
      overwritePendingRef.current = false;
      setOverwriting(false);
    }
  }

  const groupsConfirmed = isResourceConfirmed(groupsStatus);
  const groupOptions = useMemo(() => {
    const opts = groups.map((g) => ({ value: g.id ?? "", label: escapeControl(g.name || g.id || "") }));
    const current = activeValues.upstream_group;
    if (current && !opts.some((o) => o.value === current)) {
      opts.push({
        value: current,
        label: groupsConfirmed ? `${escapeControl(current)} (unavailable)` : escapeControl(current),
      });
    }
    return opts;
  }, [groups, activeValues.upstream_group, groupsConfirmed]);
  const blockOptions = useMemo(
    () => bundles.filter((b) => (b.purpose ?? "block") === "block"),
    [bundles],
  );
  const allowOptions = useMemo(
    () => bundles.filter((b) => b.purpose === "allow"),
    [bundles],
  );
  const colourOptions = useMemo(
    () =>
      COLOURS.map((c) => ({
        value: c,
        label: (
          <span className={`colour-option ${c}`}>
            <i aria-hidden />
            {PROFILE_COLOUR[c].label}
          </span>
        ),
      })),
    [],
  );

  let sectionTitle = "Profile settings";
  if (duplicateFrom) sectionTitle = "Duplicate profile";
  else if (isNew) sectionTitle = "New profile";

  return (
    <>
      {conflict && (
        <ProfileConflictBanner
          conflict={conflict}
          overwriting={overwriting}
          onReload={
            onReloadResolved
              ? () => {
                  onReloadResolved();
                  setDraft(null);
                  setUpstreamTouched(false);
                  setFieldErrors({});
                  setConflict(null);
                  setSaveError("");
                }
              : undefined
          }
          onOverwrite={() => void handleOverwrite()}
        />
      )}
      <InlineEdit
        dirty={dirty}
        unsaved={hasChanges}
        submitDisabled={overwriting}
        error={saveError}
        cancel={() => {
          if (isNew) {
            dismiss();
            return;
          }
          setDraft(null);
          setUpstreamTouched(false);
          setFieldErrors({});
          setConflict(null);
          setSaveError("");
        }}
        apply={() => submit(false)}
        submit={isNew ? "Create profile" : "Apply Changes"}
      >
        <Section title={sectionTitle}>
          <label className="field">
            Name
            <SettingInput
              aria-label="Profile name"
              value={activeValues.name}
              placeholder="Kids"
              onChange={(e) => {
                const next = e.target.value;
                updateValues(
                  (cur) => {
                    if (!isNew) return { ...cur, name: next };
                    const derivedSlug = duplicateFrom
                      ? uniqueProfileId(profileIdFromName(next), existingProfiles)
                      : profileIdFromName(next);
                    const nextId = idTouched ? cur.id : derivedSlug;
                    const nextDns = dnsTouched ? cur.dns_name : nextId;
                    return { ...cur, name: next, id: nextId, dns_name: nextDns };
                  },
                  ["name", "id", "dns_name"],
                );
              }}
            />
            {fieldErrors.name && (
              <span className="field-error" role="alert">
                {fieldErrors.name}
              </span>
            )}
          </label>
          {isNew ? (
            <label className="field">
              Immutable profile ID (used in Picket:Default:&lt;id&gt; and Picket:Allow:&lt;id&gt;)
              <SettingInput
                aria-label="Profile ID"
                value={activeValues.id}
                placeholder="kids"
                onChange={(e) => {
                  setIdTouched(true);
                  const nextId = e.target.value;
                  updateValues(
                    (cur) => ({
                      ...cur,
                      id: nextId,
                      dns_name: dnsTouched ? cur.dns_name : nextId,
                    }),
                    ["id", "dns_name"],
                  );
                }}
              />
              {fieldErrors.id && (
                <span className="field-error" role="alert">
                  {fieldErrors.id}
                </span>
              )}
            </label>
          ) : (
            <FactList
              rows={[
                {
                  label: "Immutable ID",
                  value: (
                    <>
                      <code>Picket:Default:{escapeControl(initialValues.id)}</code> ·{" "}
                      <code>Picket:Allow:{escapeControl(initialValues.id)}</code>
                    </>
                  ),
                },
              ]}
            />
          )}
          <label className="field">
            DNS name (for DoH / DoT endpoint)
            <SettingInput
              aria-label="DNS name"
              value={activeValues.dns_name}
              onChange={(e) => {
                setDnsTouched(true);
                updateValues((cur) => ({ ...cur, dns_name: e.target.value }), ["dns_name"]);
              }}
            />
            {fieldErrors.dns_name && (
              <span className="field-error" role="alert">
                {fieldErrors.dns_name}
              </span>
            )}
          </label>
          {identityWarnings.basics && (
            <ProfileDnsRenameNote
              savedDnsName={savedDnsName}
              draftDnsName={activeValues.dns_name}
              warningText={identityWarnings.basics}
              dns={encryptedDns(encryptedDnsCtx?.settings)}
            />
          )}
          <div className="field">
            Colour
            <Choice
              label="Profile colour"
              value={activeValues.colour}
              options={colourOptions}
              onChange={(v) => updateValues((cur) => ({ ...cur, colour: v as ProfileColour }))}
            />
          </div>
        </Section>

        <Section title="DNS routing & lookups">
          <div className="field">
            Upstream group
            <Choice
              label="Upstream group"
              value={activeValues.upstream_group}
              inherited={activeValues.upstream_group ? undefined : "Choose an upstream group…"}
              options={groupOptions}
              create={{ page: "groups", open: setGroupCreateReq }}
              onChange={(v) => {
                setUpstreamTouched(true);
                updateValues((cur) => ({ ...cur, upstream_group: v }), ["upstream_group"]);
              }}
            />
            <ResourceReadNote label="upstream groups" status={groupsStatus} />
            {groupsConfirmed && groups.length === 0 && (
              <small>No upstream groups configured yet. Create one from the menu above to save this profile.</small>
            )}
            {fieldErrors.upstream_group && (
              <span className="field-error" role="alert">
                {fieldErrors.upstream_group}
              </span>
            )}
          </div>
          <ProfileForwardZonesField
            forwardZones={activeValues.forward_zones}
            zones={zones}
            groups={groups}
            zonesStatus={zonesStatus}
            fieldError={fieldErrors.forward_zones}
            onChange={(next) =>
              updateValues((cur) => ({ ...cur, forward_zones: next }), ["forward_zones"])
            }
            go={go}
          />
          <ProfileLookupProvidersField
            values={activeValues}
            savedAttachments={isNew ? undefined : initialValues.lookup_providers}
            defaults={defaults}
            providers={providers}
            providersStatus={providersStatus}
            lookupScopesCtx={isNew ? undefined : lookupScopesCtx}
            profiles={existingProfiles}
            groups={groups}
            upstreams={routeUpstreamsQuery.data}
            proxies={routeProxiesQuery.data}
            edges={routeEdgesQuery.data}
            bundles={bundles}
            bundlesStatus={bundlesStatus}
            fieldErrors={fieldErrors}
            onChangeAttachments={(next: Attachment[]) => {
              if (next.some((a) => a.timing === "before_answer")) setCheckLookupRoutes(true);
              updateValues((cur) => ({ ...cur, lookup_providers: next }), [
                "lookup_providers",
                "lookup_providers.include_bundles",
                "lookup_providers.exclude_bundles",
                "trial_bundles",
              ]);
            }}
            onEditBudget={(next) => editPolicy("before_answer_budget_ms", next)}
            onResetBudget={() => resetPolicy("before_answer_budget_ms")}
            go={go}
          />
        </Section>

        <Section title="Filtering bundles">
          <OrderedBundleField
            legend="Block bundles"
            help="Checked in order. The first bundle that blocks or rewrites a name decides the reply."
            selected={activeValues.block}
            bundles={blockOptions}
            bundlesStatus={bundlesStatus}
            blockedIds={activeValues.trial_bundles}
            blockedNote="On trial"
            fieldError={fieldErrors.block}
            onChange={(next) => updateValues((cur) => ({ ...cur, block: next }), ["block"])}
          />
          <OrderedBundleField
            legend="Allow bundles"
            help="Checked before block bundles. Any matching allow rule overrides block lists."
            selected={activeValues.allow}
            bundles={allowOptions}
            bundlesStatus={bundlesStatus}
            fieldError={fieldErrors.allow}
            onChange={(next) => updateValues((cur) => ({ ...cur, allow: next }), ["allow"])}
          />
          <ProfileTrialBundlesField
            profileId={isNew ? undefined : initialValues.id}
            values={activeValues}
            bundles={bundles}
            bundlesStatus={bundlesStatus}
            providers={providers}
            duplicateSource={
              duplicateFrom
                ? {
                    id: duplicateFrom.source.id ?? "",
                    name: duplicateFrom.source.name ?? "",
                    trialBundles: duplicateFrom.source.trial_bundles ?? [],
                  }
                : undefined
            }
            fieldError={fieldErrors.trial_bundles}
            onChange={(next) =>
              updateValues((cur) => ({ ...cur, trial_bundles: next }), ["trial_bundles"])
            }
          />
        </Section>

        <ProfileDnsPolicySections
          values={activeValues}
          defaults={defaults}
          providers={providers}
          providersStatus={providersStatus}
          fieldErrors={fieldErrors}
          onEdit={editPolicy}
          onReset={resetPolicy}
          onToggleTemporaryAllows={toggleTemporaryAllows}
        />
      </InlineEdit>

      <NestedCreateDialog request={groupCreateReq} onClose={() => setGroupCreateReq(null)} />

      {!isNew && profile && encryptedDnsCtx && (
        <ProfileEncryptedDnsSection
          profileId={profile.id ?? initialValues.id}
          savedDnsName={savedDnsName}
          context={encryptedDnsCtx}
          go={go}
        />
      )}

      {!isNew && onDuplicate && (
        <div className="delete-row">
          <button
            type="button"
            className="action text-link"
            disabled={dirty}
            title={
              dirty
                ? "Apply or cancel changes before duplicating"
                : "Copy this profile's settings into a new profile with a fresh ID"
            }
            onClick={onDuplicate}
          >
            <Copy size={15} /> Duplicate profile
          </button>
        </div>
      )}

      {!isNew && profile && !profile.system && (
        <ProfileDeleteAction
          profileId={initialValues.id}
          profileName={initialValues.name}
          encryptedDnsCtx={encryptedDnsCtx}
          deleteProfile={deleteProfile}
          onDeleted={() => {
            onSaveNotice?.(initialValues.id, null);
            setDraft(null);
            go("profiles");
            notify("Profile deleted");
          }}
        />
      )}
    </>
  );
}

function formatReachTotal(
  reach: { devices_total: number; complete: boolean } | undefined,
  isPending: boolean,
): string {
  if (reach) return `${fmt(reach.devices_total)}${reach.complete ? "" : "+"}`;
  return isPending ? "…" : "—";
}

const REASON_DISAMBIGUATION: Record<string, string> = {
  group_profile: "client group",
  device_tag: "device tag",
  group_conflict: "client groups",
  tag_conflict: "device tags",
};

function observedReasonRows(
  byReason: Readonly<Record<string, number>>,
  suffix: string,
): { key: string; label: string; value: string }[] {
  const entries = Object.entries(byReason).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const labelCounts = new Map<string, number>();
  for (const [reason] of entries) {
    const base = assignmentReason(reason);
    labelCounts.set(base, (labelCounts.get(base) ?? 0) + 1);
  }
  return entries.map(([reason, count]) => {
    const base = assignmentReason(reason);
    const duplicate = (labelCounts.get(base) ?? 0) > 1;
    const qualifier = REASON_DISAMBIGUATION[reason] ?? reason;
    return {
      key: reason,
      label: duplicate ? `${base} (${qualifier})` : base,
      value: `${fmt(count)}${suffix} ${count === 1 ? "device" : "devices"}`,
    };
  });
}

function formatAmbiguousDeviceNote(
  resolution: Extract<UniqueDeviceResolution, { status: "ambiguous" }>,
): string {
  if (resolution.gatewayCount > 1) {
    return ` · Matches ${fmt(resolution.gatewayCount)} gateways (unlinked)`;
  }
  return ` · Matches ${fmt(resolution.count)} known devices (unlinked)`;
}

type ProfileReachRow = NonNullable<ReturnType<typeof useProfileReach>["data"]>["devices"][number];

function ObservedDeviceRow({
  row,
  devicesByMac,
  edges,
  go,
}: Readonly<{
  row: ProfileReachRow;
  devicesByMac: KnownDevicesByMac;
  edges: ReturnType<typeof useEdges>["data"];
  go: Go;
}>) {
  const reasonLabel = assignmentReason(row.selected ?? "not_recorded");
  const countText = `${fmt(row.queries)} ${row.queries === 1 ? "query" : "queries"}`;
  const seenText = timestamp(row.last_seen);
  const resolution = resolveUniqueKnownDeviceByMac(row.device, devicesByMac, edges);
  if (resolution.status === "matched") {
    const showKey = resolution.target.label.toLowerCase() !== row.device.toLowerCase();
    const prefixText = [
      ...(showKey ? [escapeControl(row.device)] : []),
      reasonLabel,
      countText,
    ].join(" · ");
    return (
      <LinkRow
        go={go}
        page={resolution.target.page}
        id={resolution.target.id}
        label={escapeControl(resolution.target.label)}
        meta={
          <>
            {prefixText} · {seenText}
          </>
        }
        icon={<MonitorSmartphone size={16} />}
      />
    );
  }
  const extraNote = resolution.status === "ambiguous" ? formatAmbiguousDeviceNote(resolution) : "";
  return (
    <div className="row">
      <MonitorSmartphone size={16} />
      <span>
        <strong>{escapeControl(row.device)}</strong>
        <small>
          {" "}
          · {reasonLabel} · {countText} · {seenText}
          {extraNote}
        </small>
      </span>
    </div>
  );
}

function ProfileObservedDevicesSection({
  reach,
  range,
  knownDevices,
  edges,
  go,
}: Readonly<{
  reach: NonNullable<ReturnType<typeof useProfileReach>["data"]>;
  range: TimeSpan;
  knownDevices: ReturnType<typeof useKnownDevices>["data"];
  edges: ReturnType<typeof useEdges>["data"];
  go: Go;
}>) {
  const suffix = reach.complete ? "" : "+";
  const reasonRows = useMemo(() => observedReasonRows(reach.by_reason, suffix), [reach.by_reason, suffix]);
  const devicesByMac = useMemo(() => indexKnownDevicesByMac(knownDevices), [knownDevices]);

  return (
    <Section title="Observed devices" action={<small>{rangeLabel(range)}</small>}>
      <p>
        Devices whose DNS queries used this profile in {rangeLabel(range).toLowerCase()}, shown separately from current
        UniFi assignments (including devices later reassigned).
      </p>
      {reasonRows.length > 0 && <FactList rows={reasonRows} />}
      {reach.devices.length === 0 ? (
        <p>No devices were observed using this profile in this range.</p>
      ) : (
        <div className="field">
          {reach.devices.map((r) => (
            <ObservedDeviceRow
              key={`${r.device}:${r.selected ?? "not_recorded"}`}
              row={r}
              devicesByMac={devicesByMac}
              edges={edges}
              go={go}
            />
          ))}
        </div>
      )}
    </Section>
  );
}

function ProfileActivitySection({
  profileId,
  range,
  onRangeChange,
  go,
}: Readonly<{
  profileId: string;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
}>) {
  const [selectedDecisions, setSelectedDecisions] = useState<string[]>([]);
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const queriesFilters = useMemo(
    () => scopedQueriesFilters(range, selectedDecisions, { profile: profileId }),
    [range, selectedDecisions, profileId],
  );
  const keepPrevious = Boolean(range.hours);
  const reachQuery = useProfileReach(profileId, rangeParams, undefined, { keepPrevious });
  const totalsQuery = useLogTotals({ ...rangeParams, profile: profileId, most: true }, { keepPrevious });
  const knownDevicesQuery = useKnownDevices();
  const edgesQuery = useEdges();
  const reach = reachQuery.data;
  const totals = totalsQuery.data;

  let activityContent: ReactNode;
  if (totalsQuery.error && !totals) {
    activityContent = (
      <RangeErrorNote
        error={totalsQuery.error}
        title="Could not load profile activity"
        onRetry={() => void totalsQuery.refetch()}
        onResetRange={onRangeChange}
      />
    );
  } else if (totalsQuery.isPending && !totals) {
    activityContent = <p>Loading profile DNS activity…</p>;
  } else if (totals) {
    activityContent = (
      <>
        {totalsQuery.error && (
          <RangeErrorNote
            error={totalsQuery.error}
            title="Could not refresh profile activity"
            onRetry={() => void totalsQuery.refetch()}
            onResetRange={onRangeChange}
          />
        )}
        <LiveDecisionSummary
          totals={totals}
          range={range}
          summaryLabel="Profile DNS activity"
          selectedDecisions={selectedDecisions}
          onSelectedChange={setSelectedDecisions}
        />
      </>
    );
  }

  return (
    <>
      <Section title="Profile overview" action={<small>{rangeLabel(range)}</small>}>
        {reachQuery.error && (
          <RangeErrorNote
            error={reachQuery.error}
            title={reach ? "Could not refresh profile reach" : "Could not load profile reach"}
            onRetry={() => void reachQuery.refetch()}
            onResetRange={onRangeChange}
          />
        )}
        <ClippedRangeNote range={reach?.range} hideIncomplete />
        <FactList
          rows={[
            { label: "Active devices reached", value: formatReachTotal(reach, reachQuery.isPending) },
            { label: "Queries in range", value: formatOptionalMetric(totals?.total, totalsQuery.isPending) },
            {
              label: "Blocked in range",
              value: formatOptionalMetric(
                totals ? (totals.by_decision.block ?? 0) : undefined,
                totalsQuery.isPending,
              ),
            },
          ]}
        />
        {reach && !reach.complete && (
          <Note title="Reach list truncated">
            <p>More than 1,000 device-selection rows matched this profile in the selected range.</p>
          </Note>
        )}
      </Section>
      {reach && (
        <ProfileObservedDevicesSection
          reach={reach}
          range={range}
          knownDevices={knownDevicesQuery.data}
          edges={edgesQuery.data}
          go={go}
        />
      )}
      <Section
        title="DNS activity"
        action={
          <span className="row">
            <small>{rangeLabel(range)}</small>
            <a
              className="text-link"
              {...go.link("queries", undefined, undefined, undefined, undefined, queriesFilters)}
            >
              View in Queries <ArrowUpRight size={14} />
            </a>
          </span>
        }
      >
        {activityContent}
      </Section>
      {totals?.most && (
        <LiveTopDomainsSection requested={totals.most.names} blocked={totals.most.blocked_names} />
      )}
    </>
  );
}

function ProfileSettingsTabContent({
  profileId,
  profile,
  existingProfiles,
  resolvedQuery,
  groups,
  groupsStatus,
  bundles,
  bundlesStatus,
  zones,
  zonesStatus,
  providers,
  providersStatus,
  lookupScopesCtx,
  encryptedDnsCtx,
  onDuplicate,
  onSaveNotice,
  go,
  dismiss,
}: Readonly<{
  profileId: string;
  profile: ProfileDef;
  existingProfiles: readonly ProfileDef[];
  resolvedQuery: ReturnType<typeof useProfileResolved>;
  groups: UpstreamGroupDef[];
  groupsStatus: ResourceReadState;
  bundles: BundleDef[];
  bundlesStatus: ResourceReadState;
  zones: ForwardZoneDef[];
  zonesStatus: ResourceReadState;
  providers: LookupProviderDef[];
  providersStatus: ResourceReadState;
  lookupScopesCtx: ProfileLookupScopesContext;
  encryptedDnsCtx: ProfileEncryptedDnsContext;
  onDuplicate: () => void;
  onSaveNotice?: (profileId: string, notice: ProfileSaveNotice | null) => void;
  go: Go;
  dismiss: () => void;
}>) {
  if (resolvedQuery.isPending) {
    return <p data-settings-loading="true">Loading profile settings…</p>;
  }
  if (resolvedQuery.error && !resolvedQuery.data) {
    return (
      <ReadErrorNote
        title="Could not load profile settings"
        error={resolvedQuery.error}
        retrying={resolvedQuery.isFetching}
        onRetry={() => void resolvedQuery.refetch()}
      />
    );
  }
  return (
    <>
      {Boolean(resolvedQuery.error) && (
        <ReadErrorNote
          title="Could not refresh profile settings"
          prefix="Showing last loaded settings. "
          error={resolvedQuery.error}
          retrying={resolvedQuery.isFetching}
          onRetry={() => void resolvedQuery.refetch()}
        />
      )}
      <ProfileEditorForm
        key={profile.id ?? profileId}
        profile={profile}
        resolved={resolvedQuery.data}
        onReloadResolved={() => void resolvedQuery.refetch()}
        isNew={false}
        existingProfiles={existingProfiles}
        groups={groups}
        groupsStatus={groupsStatus}
        bundles={bundles}
        bundlesStatus={bundlesStatus}
        zones={zones}
        zonesStatus={zonesStatus}
        providers={providers}
        providersStatus={providersStatus}
        lookupScopesCtx={lookupScopesCtx}
        encryptedDnsCtx={encryptedDnsCtx}
        onDuplicate={onDuplicate}
        onSaveNotice={onSaveNotice}
        go={go}
        dismiss={dismiss}
      />
    </>
  );
}

function ProfileForwardZonesSection({
  zoneIds,
  zones,
  groups,
  zonesPending,
  go,
}: Readonly<{
  zoneIds: readonly string[];
  zones: readonly ForwardZoneDef[];
  groups: readonly UpstreamGroupDef[];
  zonesPending: boolean;
  go: Go;
}>) {
  if (zoneIds.length === 0) return null;
  const zoneById = new Map(zones.map((z) => [z.id ?? "", z]));
  const groupNames = new Map(groups.map((g) => [g.id ?? "", g.name || g.id || ""]));
  return (
    <Section title="Forward zones">
      {zoneIds.map((zoneId) => {
        const zone = zoneById.get(zoneId);
        let label = escapeControl(zoneId);
        let meta: ReactNode = zonesPending ? "Loading…" : "Forward zone";
        if (zone) {
          label = escapeControl(zone.zone || zoneId);
          const groupLabel = zone.group ? (groupNames.get(zone.group) ?? zone.group) : "—";
          meta = `${escapeControl(groupLabel)} · ${termLabel(ZONE_FALLBACK, zone.fallback ?? "none")}`;
        }
        return (
          <LinkRow
            key={zoneId}
            go={go}
            page="zones"
            id={zoneId}
            label={label}
            meta={meta}
            icon={<Route size={16} />}
          />
        );
      })}
    </Section>
  );
}

function ProfileLookupProvidersSection({
  attachments,
  providers,
  bundles,
  profiles,
  lookupScopesCtx,
  go,
}: Readonly<{
  attachments: readonly NonNullable<ProfileDef["lookup_providers"]>[number][];
  providers: readonly LookupProviderDef[];
  bundles: readonly BundleDef[];
  profiles: readonly ProfileDef[];
  lookupScopesCtx: ProfileLookupScopesContext;
  go: Go;
}>) {
  if (attachments.length === 0) return null;
  const byId = new Map(providers.map((p) => [p.id ?? "", p]));
  const scopeByProvider = new Map(
    (lookupScopesCtx.data?.items ?? []).map((item) => [item.provider, item]),
  );
  return (
    <Section title="Lookup providers">
      {Boolean(lookupScopesCtx.error) && (
        <Note
          severity="warning"
          title="Could not load effective lookup scopes"
          action={
            <button type="button" className="text-link" onClick={lookupScopesCtx.onRetry}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(lookupScopesCtx.error)}</p>
        </Note>
      )}
      {lookupScopesCtx.isPending && !lookupScopesCtx.data && <p>Loading effective lookup scopes…</p>}
      {attachments.map((a, idx) => {
        const pid = a.provider ?? "";
        if (!pid) return null;
        const provider = byId.get(pid);
        const scopeItem = scopeByProvider.get(pid);
        const phase = termLabel(LOOKUP_TIMING, a.timing ?? "before_answer");
        const missing = scopeItem?.exists === false;
        return (
          <div key={`${pid}:${idx}`} className="live-subcard">
            {missing ? (
              <div className="provider-order">
                <span>
                  <Radar size={16} /> <strong>{escapeControl(provider?.name || pid)}</strong>
                  <small> · {idx + 1} · {phase} · Missing</small>
                </span>
              </div>
            ) : (
              <LinkRow
                go={go}
                page="lookups"
                id={pid}
                label={escapeControl(provider?.name || pid)}
                meta={`${idx + 1} · ${phase}`}
                icon={<Radar size={16} />}
              />
            )}
            {scopeItem && (
              <EffectiveLookupScopeSummary
                item={scopeItem}
                provider={provider}
                bundles={bundles}
                profiles={profiles}
                go={go}
              />
            )}
          </div>
        );
      })}
    </Section>
  );
}

function ProfileFilteringBundlesSection({
  profileId,
  allowIds,
  blockIds,
  trialIds,
  bundles,
  bundlesStatus,
  go,
}: Readonly<{
  profileId: string;
  allowIds: readonly string[];
  blockIds: readonly string[];
  trialIds: readonly string[];
  bundles: readonly BundleDef[];
  bundlesStatus: ResourceReadState;
  go: Go;
}>) {
  const byId = useMemo(() => new Map(bundles.map((b) => [b.id ?? "", b])), [bundles]);
  const confirmed = isResourceConfirmed(bundlesStatus);
  const totalCount = allowIds.length + blockIds.length + trialIds.length;

  const renderBundleEntry = (bid: string, role: "allow" | "block" | "trial", idx: number) => {
    const bundle = byId.get(bid);
    let roleMeta: string;
    if (role === "allow") {
      roleMeta = `${idx + 1} · Allow`;
    } else if (role === "block") {
      roleMeta = `${idx + 1} · Block`;
    } else {
      roleMeta =
        bundle?.trial_profile === profileId ? "Trial · Generated single-feed trial" : "Trial";
    }
    const icon = role === "trial" ? <FlaskConical size={16} /> : <Layers size={16} />;
    if (bundle) {
      return (
        <LinkRow
          key={`${role}:${bid}:${idx}`}
          go={go}
          page="bundles"
          id={bid}
          label={escapeControl(bundle.name || bid)}
          meta={roleMeta}
          icon={icon}
        />
      );
    }
    let stateSuffix = "";
    if (bundlesStatus.pending && !bundlesStatus.hasData) stateSuffix = " · Loading…";
    else if (confirmed) stateSuffix = " · Unavailable";
    return (
      <div key={`${role}:${bid}:${idx}`} className="row">
        {icon}
        <span>
          <strong>{escapeControl(bid)}</strong>
          <small>
            {" "}
            · {roleMeta}
            {stateSuffix}
          </small>
        </span>
      </div>
    );
  };

  return (
    <Section title="Filtering bundles">
      <ResourceReadNote label="bundles" status={bundlesStatus} />
      {totalCount === 0 ? (
        <p>No allow, block, or trial bundles assigned.</p>
      ) : (
        <>
          {allowIds.map((bid, idx) => renderBundleEntry(bid, "allow", idx))}
          {blockIds.map((bid, idx) => renderBundleEntry(bid, "block", idx))}
          {trialIds.map((bid, idx) => renderBundleEntry(bid, "trial", idx))}
        </>
      )}
    </Section>
  );
}

function ProfileActiveTrials({
  profile,
  bundles,
  bundlesStatus,
  profiles,
  range,
  onRangeChange,
  go,
}: Readonly<{
  profile: ProfileDef;
  bundles: readonly BundleDef[];
  bundlesStatus: ResourceReadState;
  profiles: readonly ProfileDef[];
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
}>) {
  const [latestTransition, setLatestTransition] = useState<TrialRevisionSync | null>(null);
  const trialIds = profile.trial_bundles ?? [];
  if (!profile.id || trialIds.length === 0) return null;
  const byId = new Map(bundles.filter((b): b is BundleDef & { id: string } => typeof b.id === "string").map((b) => [b.id, b]));
  const ownedProfile = profile as ProfileDef & { id: string };
  const confirmed = isResourceConfirmed(bundlesStatus);

  return (
    <>
      {trialIds.map((bid) => {
        const bundle = byId.get(bid);
        if (!bundle) {
          return (
            <Section key={`missing-trial:${bid}:${ownedProfile.id}`} title={`Trial · ${escapeControl(bid)}`}>
              <ResourceReadNote label="trial bundles" status={bundlesStatus} />
              {confirmed && <p>Trial bundle <code>{escapeControl(bid)}</code> is unavailable.</p>}
            </Section>
          );
        }
        return (
          <LiveBundleTrialCard
            key={`${bundle.id}:${ownedProfile.id}`}
            profile={ownedProfile}
            bundle={bundle}
            bundles={bundles}
            profiles={profiles}
            subject="bundle"
            range={range}
            onRangeChange={onRangeChange}
            latestTransition={latestTransition}
            onTrialTransition={setLatestTransition}
            go={go}
          />
        );
      })}
    </>
  );
}

function renderUpstreamGroupFact(
  groupId: string,
  groups: readonly UpstreamGroupDef[],
  groupsStatus: ResourceReadState,
  go: Go,
): ReactNode {
  if (!groupId) return "—";
  const found = groups.find((g) => g.id === groupId);
  if (found) {
    return (
      <a className="text-link" {...go.link("groups", groupId)}>
        {escapeControl(found.name || groupId)}
      </a>
    );
  }
  if (groupsStatus.pending && !groupsStatus.hasData) return `${escapeControl(groupId)} (loading…)`;
  if (isResourceConfirmed(groupsStatus)) return `${escapeControl(groupId)} (unavailable)`;
  return escapeControl(groupId);
}

function ProfileOverviewPanel({
  profileId,
  profile,
  title,
  profiles,
  zones,
  zonesPending,
  zonesError,
  groups,
  groupsStatus,
  bundles,
  bundlesStatus,
  feeds,
  providers,
  providersPending,
  providersError,
  lookupScopesCtx,
  encryptedDnsCtx,
  range,
  onRangeChange,
  go,
}: Readonly<{
  profileId: string;
  profile: ProfileDef;
  title: string;
  profiles: readonly ProfileDef[];
  zones: readonly ForwardZoneDef[];
  zonesPending: boolean;
  zonesError: unknown;
  groups: readonly UpstreamGroupDef[];
  groupsStatus: ResourceReadState;
  bundles: readonly BundleDef[];
  bundlesStatus: ResourceReadState;
  feeds: readonly FeedDef[];
  providers: readonly LookupProviderDef[];
  providersPending: boolean;
  providersError: unknown;
  lookupScopesCtx: ProfileLookupScopesContext;
  encryptedDnsCtx: ProfileEncryptedDnsContext;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
}>) {
  const effectiveVals = valuesOf(profile);
  const { colour, label: colourLabel } = resolveProfileColour(effectiveVals.colour);
  const savedDnsName = profile.dns_name || profileId;
  const allowPolicy = parseProfileTemporaryAllowPolicy(effectiveVals.temporary_allows);
  let selfServiceText = "Disabled";
  if (allowPolicy.enabled) {
    const scope = allowPolicy.ips ? "names and IP addresses" : "names only";
    selfServiceText = `Up to ${formatAllowDurationLabel(allowPolicy.maxDurationS)} (${scope})`;
  } else if (allowPolicy.zeroDenied) {
    selfServiceText = "Disabled (0s max duration)";
  }

  return (
    <>
      <Identity icon={<ShieldCheck size={22} />} title={title}>
        <span className={`colour-option ${colour}`}>
          <i aria-hidden />
          {colourLabel}
        </span>{" "}
        · <code>{escapeControl(profileId)}</code>
        {profile.system && <> · System profile</>}
      </Identity>
      <Section title="Profile details">
        <ResourceReadNote label="upstream groups" status={groupsStatus} />
        <FactList
          rows={[
            {
              label: "Colour",
              value: (
                <span className={`colour-option ${colour}`}>
                  <i aria-hidden />
                  {colourLabel}
                </span>
              ),
            },
            { label: "UniFi default group/tag", value: <code>Picket:Default:{escapeControl(profileId)}</code> },
            { label: "UniFi allow group/tag", value: <code>Picket:Allow:{escapeControl(profileId)}</code> },
            { label: "DNS name", value: escapeControl(savedDnsName) },
            {
              label: "Upstream group",
              value: renderUpstreamGroupFact(effectiveVals.upstream_group, groups, groupsStatus, go),
            },
            { label: "Query log", value: termLabel(QUERY_LOG, effectiveVals.query_log) },
            { label: "Block response", value: formatBlockResponseSummary(effectiveVals.block_response) },
            { label: "Answer TTL", value: `${effectiveVals.ttl.min ?? 0}–${effectiveVals.ttl.max ?? 0} s` },
            { label: "Answer checks", value: termLabel(RESPONSE_CHECKS, effectiveVals.response_checks) },
            { label: "Private reverse lookups", value: termLabel(PRIVATE_REVERSE, effectiveVals.private_reverse) },
            { label: "Forward zones", value: fmt(effectiveVals.forward_zones.length) },
            { label: "Lookup providers", value: fmt(effectiveVals.lookup_providers.length) },
            { label: "Self-service temporary allows", value: selfServiceText },
          ]}
        />
      </Section>
      <ProfileFilteringBundlesSection
        profileId={profileId}
        allowIds={effectiveVals.allow}
        blockIds={effectiveVals.block}
        trialIds={effectiveVals.trial_bundles}
        bundles={bundles}
        bundlesStatus={bundlesStatus}
        go={go}
      />
      <ProfileEncryptedDnsSection
        profileId={profileId}
        savedDnsName={savedDnsName}
        context={encryptedDnsCtx}
        go={go}
      />
      <ProfileCheckName
        key={profileId}
        profile={profile}
        zones={zones}
        zonesPending={zonesPending}
        zonesError={zonesError}
        groups={groups}
        bundles={bundles}
        feeds={feeds}
        providers={providers}
        providersPending={providersPending}
        providersError={providersError}
        lookupScopes={lookupScopesCtx.data}
        lookupScopesPending={lookupScopesCtx.isPending}
        lookupScopesError={lookupScopesCtx.error}
        onRetryLookupScopes={lookupScopesCtx.onRetry}
      />
      <ProfileForwardZonesSection
        zoneIds={profile.forward_zones ?? []}
        zones={zones}
        groups={groups}
        zonesPending={zonesPending}
        go={go}
      />
      <ProfileLookupProvidersSection
        attachments={profile.lookup_providers ?? []}
        providers={providers}
        bundles={bundles}
        profiles={profiles}
        lookupScopesCtx={lookupScopesCtx}
        go={go}
      />
      <ProfileActivitySection key={`activity:${profileId}`} profileId={profileId} range={range} onRangeChange={onRangeChange} go={go} />
      <ProfileActiveTrials
        key={`trials:${profileId}`}
        profile={profile}
        bundles={bundles}
        bundlesStatus={bundlesStatus}
        profiles={profiles}
        range={range}
        onRangeChange={onRangeChange}
        go={go}
      />
    </>
  );
}

function ProfileDraftPanel({
  duplicateFrom,
  profiles,
  groups,
  groupsStatus,
  bundles,
  bundlesStatus,
  zones,
  zonesStatus,
  providers,
  providersStatus,
  onSaveNotice,
  go,
  dismiss,
}: Readonly<{
  duplicateFrom: DuplicateSeed | null;
  profiles: readonly ProfileDef[];
  groups: readonly UpstreamGroupDef[];
  groupsStatus: ResourceReadState;
  bundles: readonly BundleDef[];
  bundlesStatus: ResourceReadState;
  zones: readonly ForwardZoneDef[];
  zonesStatus: ResourceReadState;
  providers: readonly LookupProviderDef[];
  providersStatus: ResourceReadState;
  onSaveNotice?: (profileId: string, notice: ProfileSaveNotice | null) => void;
  go: Go;
  dismiss: () => void;
}>) {
  const heading = duplicateFrom ? "Duplicate profile" : "New profile";
  const formKey = duplicateFrom ? `dup:${duplicateFrom.source.id ?? ""}` : "new";
  return (
    <>
      <div className="panel-head">
        <strong>{heading}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <div className="tab-body">
          <ProfileEditorForm
            key={formKey}
            profile={undefined}
            resolved={undefined}
            isNew
            duplicateFrom={duplicateFrom ?? undefined}
            existingProfiles={profiles}
            groups={groups}
            groupsStatus={groupsStatus}
            bundles={bundles}
            bundlesStatus={bundlesStatus}
            zones={zones}
            zonesStatus={zonesStatus}
            providers={providers}
            providersStatus={providersStatus}
            onSaveNotice={onSaveNotice}
            go={go}
            dismiss={dismiss}
          />
        </div>
      </div>
    </>
  );
}

export function LiveProfileInspector({
  profileId,
  tab,
  setTab,
  range,
  onRangeChange,
  go,
  dismiss,
  guard,
  saveNotice,
  onSaveNotice,
}: Readonly<{
  profileId: string;
  tab: string;
  setTab: SelectTab;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
  dismiss: () => void;
  guard?: (action: () => void) => void;
  saveNotice?: ProfileSaveNotice;
  onSaveNotice?: (profileId: string, notice: ProfileSaveNotice | null) => void;
}>) {
  const isNew = profileId === CREATE_ID;
  const [duplicateFrom, setDuplicateFrom] = useState<DuplicateSeed | null>(null);
  const profilesQuery = useEntities("profiles");
  const resolvedQuery = useProfileResolved(isNew ? undefined : profileId);
  const groupsQuery = useEntities("upstream-groups");
  const bundlesQuery = useEntities("bundles");
  const feedsQuery = useEntities("feeds");
  const zonesQuery = useEntities("forward-zones");
  const providersQuery = useEntities("lookup-providers");
  useControllerStatus();
  const usageQuery = useUnifiProfileUsage(isNew ? undefined : profileId);
  const settingsQuery = useSettings({ enabled: !isNew });

  const profiles = useMemo(() => profilesQuery.data ?? [], [profilesQuery.data]);
  const profile = isNew ? undefined : profiles.find((p) => p.id === profileId);
  const hasLookupAttachments = (profile?.lookup_providers?.length ?? 0) > 0;
  const lookupScopesQuery = useProfileLookupScopes(isNew ? undefined : profileId, !isNew && hasLookupAttachments);
  const lookupScopesCtx: ProfileLookupScopesContext = {
    data: lookupScopesQuery.data,
    isPending: hasLookupAttachments && lookupScopesQuery.isPending,
    error: hasLookupAttachments ? lookupScopesQuery.error : null,
    onRetry: () => void lookupScopesQuery.refetch(),
  };
  const usage = isNew ? undefined : usageQuery.data?.find((u) => u.profile === profileId);
  const groups = useMemo(() => groupsQuery.data ?? [], [groupsQuery.data]);
  const bundles = useMemo(() => bundlesQuery.data ?? [], [bundlesQuery.data]);
  const feeds: FeedDef[] = useMemo(() => feedsQuery.data ?? [], [feedsQuery.data]);
  const zones = useMemo(() => zonesQuery.data ?? [], [zonesQuery.data]);
  const providers = useMemo(() => providersQuery.data ?? [], [providersQuery.data]);
  const retryZones = () => void zonesQuery.refetch();
  const retryProviders = () => void providersQuery.refetch();
  const groupsStatus: ResourceReadState = {
    pending: groupsQuery.isPending,
    fetching: groupsQuery.isFetching,
    hasData: groupsQuery.data !== undefined,
    error: groupsQuery.error,
    onRetry: () => void groupsQuery.refetch(),
  };
  const bundlesStatus: ResourceReadState = {
    pending: bundlesQuery.isPending,
    fetching: bundlesQuery.isFetching,
    hasData: bundlesQuery.data !== undefined,
    error: bundlesQuery.error,
    onRetry: () => void bundlesQuery.refetch(),
  };
  const zonesStatus: ResourceReadState = {
    pending: zonesQuery.isPending,
    fetching: zonesQuery.isFetching,
    hasData: zonesQuery.data !== undefined,
    error: zonesQuery.error,
    onRetry: retryZones,
  };
  const providersStatus: ResourceReadState = {
    pending: providersQuery.isPending,
    fetching: providersQuery.isFetching,
    hasData: providersQuery.data !== undefined,
    error: providersQuery.error,
    onRetry: retryProviders,
  };
  const encryptedDnsCtx: ProfileEncryptedDnsContext = {
    settings: settingsQuery.data?.settings,
    settingsPending: settingsQuery.isPending,
    settingsError: settingsQuery.error,
    onRetrySettings: () => void settingsQuery.refetch(),
    usage,
    usagePending: usageQuery.isPending,
    usageFetching: usageQuery.isFetching,
    usageHasData: usageQuery.data !== undefined,
    usageError: usageQuery.error,
    onRetryUsage: () => void usageQuery.refetch(),
  };

  if (isNew || duplicateFrom) {
    const closeDraft = duplicateFrom
      ? () => {
          const close = () => setDuplicateFrom(null);
          if (guard) guard(close);
          else close();
        }
      : dismiss;
    return (
      <ProfileDraftPanel
        duplicateFrom={duplicateFrom}
        profiles={profiles}
        groups={groups}
        groupsStatus={groupsStatus}
        bundles={bundles}
        bundlesStatus={bundlesStatus}
        zones={zones}
        zonesStatus={zonesStatus}
        providers={providers}
        providersStatus={providersStatus}
        onSaveNotice={onSaveNotice}
        go={go}
        dismiss={closeDraft}
      />
    );
  }

  if (profilesQuery.isPending) {
    return (
      <>
        <div className="panel-head">
          <strong>{escapeControl(profileId)}</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <p data-settings-loading="true">Loading profile…</p>
          </div>
        </div>
      </>
    );
  }

  if (!profile && profilesQuery.error) {
    return (
      <>
        <div className="panel-head">
          <strong>Profile unavailable</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <ReadErrorNote
              title="Could not load profile"
              error={profilesQuery.error}
              retrying={profilesQuery.isFetching}
              onRetry={() => void profilesQuery.refetch()}
            />
          </div>
        </div>
      </>
    );
  }

  if (!profile) {
    return (
      <>
        <div className="panel-head">
          <strong>Profile not found</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <Note severity="warning" title="Profile not found">
              <p>Core has no profile named {escapeControl(profileId)}.</p>
            </Note>
          </div>
        </div>
      </>
    );
  }

  const title = escapeControl(profile.name || profileId);
  const overview = (
    <ProfileOverviewPanel
      profileId={profileId}
      profile={profile}
      title={title}
      profiles={profiles}
      zones={zones}
      zonesPending={zonesQuery.isPending}
      zonesError={zonesQuery.error}
      groups={groups}
      groupsStatus={groupsStatus}
      bundles={bundles}
      bundlesStatus={bundlesStatus}
      feeds={feeds}
      providers={providers}
      providersPending={providersQuery.isPending}
      providersError={providersQuery.error}
      lookupScopesCtx={lookupScopesCtx}
      encryptedDnsCtx={encryptedDnsCtx}
      range={range}
      onRangeChange={onRangeChange}
      go={go}
    />
  );

  const settingsContent = (
    <ProfileSettingsTabContent
      profileId={profileId}
      profile={profile}
      existingProfiles={profiles}
      resolvedQuery={resolvedQuery}
      groups={groups}
      groupsStatus={groupsStatus}
      bundles={bundles}
      bundlesStatus={bundlesStatus}
      zones={zones}
      zonesStatus={zonesStatus}
      providers={providers}
      providersStatus={providersStatus}
      lookupScopesCtx={lookupScopesCtx}
      encryptedDnsCtx={encryptedDnsCtx}
      onDuplicate={() => {
        const effective = isPlainObject(resolvedQuery.data?.effective)
          ? (resolvedQuery.data.effective as ProfileDef)
          : profile;
        setDuplicateFrom({
          source: effective,
          stored: resolvedQuery.data?.stored ?? profile,
        });
      }}
      onSaveNotice={onSaveNotice}
      go={go}
      dismiss={dismiss}
    />
  );

  return (
    <>
      <div className="panel-head">
        <strong>{title}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        {saveNotice && saveNotice.warnings.length > 0 && (
          <ProfileSaveWarningsNote
            notice={saveNotice}
            onDismiss={() => onSaveNotice?.(profileId, null)}
          />
        )}
        <Panels
          tab={tab}
          setTab={setTab}
          items={[
            { label: "Overview", content: overview },
            { label: "Settings", content: settingsContent },
            {
              label: "Assignments",
              content: (
                <ProfileAssignmentsPanel
                  profileId={profileId}
                  usage={usage}
                  isPending={usageQuery.isPending}
                  isFetching={usageQuery.isFetching}
                  hasData={usageQuery.data !== undefined}
                  error={usageQuery.error}
                  onRetry={() => void usageQuery.refetch()}
                  go={go}
                />
              ),
            },
          ]}
        />
      </div>
    </>
  );
}
