import { useMemo, useState, type ReactNode } from "react";
import { MonitorSmartphone, Network, Plus, Route, ShieldCheck, X } from "lucide-react";
import { ApiError, StaleEntity, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { useDeleteEntity, useEntities, useProfileResolved, useSaveEntity } from "@/api/queries/entities";
import { useLogTotals, useProfileReach } from "@/api/queries/telemetry";
import { useUnifiProfileUsage } from "@/api/queries/unifi";
import type {
  BundleDef,
  ForwardZoneDef,
  ProfileDef,
  ProfileUsage,
  ResolvedView,
  UpstreamGroupDef,
} from "@/api/types";
import { COLOURS, valuesOf, withoutSystem } from "@/features/profiles/model";
import { metricsRangeParams } from "@/features/status/metrics";
import { parseDuration } from "@/lib/format";
import { isProfileId, profileIdFromName } from "@/lib/ids";
import { deepEqual } from "@/lib/merge";
import { ZONE_FALLBACK, label as termLabel } from "@/lib/terms";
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
  Toggle,
} from "../../console/primitives";
import { CREATE_ID, fmt, lowerLabel, pages, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { rangeLabel, type TimeSpan } from "../../console/time-span";
import { encodeClientKey } from "./clients";
import { LiveDecisionSummary, LiveTopDomainsSection } from "./edge-telemetry";
import { encodeUnifiDeviceId } from "./edges";
import { encodeNetworkKey } from "./networks";
import { useLiveSession } from "./provider";
import { shouldSelectLiveRow } from "./helpers";
import { ClippedRangeNote, RangeErrorNote } from "./time-range";
import { LiveBundleTrialCard } from "./trials";
import { mapWriteError } from "./write-feedback";

const MAX_ALLOW_S = 72 * 3600;
const MIN_ALLOW_S = 60;

function validateMaxDuration(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed === "0" || trimmed === "0s") return null;
  const s = parseDuration(trimmed);
  if (s == null || !Number.isFinite(s)) {
    return "Enter a duration like 1m, 1h, 1d, 72h, or 0 to deny.";
  }
  if (s > 0 && s < MIN_ALLOW_S) return "Minimum non-zero temporary allow duration is 1 minute (1m).";
  if (s > MAX_ALLOW_S) return "Maximum temporary allow duration is 72 hours (72h).";
  return null;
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

function ProfilesTableRow({
  profile,
  selected,
  queryCount,
  usage,
  rowLink,
  selectRow,
}: Readonly<{
  profile: ProfileDef;
  selected: boolean;
  queryCount: string;
  usage: ProfileUsage | undefined;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
}>) {
  const id = profile.id ?? "";
  const netCount = usage?.bindings.length ?? 0;
  const memCount = usage?.members.length ?? 0;
  const allows = profile.temporary_allows;
  const assignmentLabel = netCount > 0 || memCount > 0 ? `${fmt(netCount)} net · ${fmt(memCount)} dev` : "Unused";
  return (
    <tr
      aria-selected={selected || undefined}
      onClick={(event) => {
        if (shouldSelectLiveRow(event)) selectRow(id);
      }}
    >
      <td>
        <a className="row-link" {...rowLink(id)}>
          <ShieldCheck size={16} />
          <span>{escapeControl(profile.name || id)}</span>
        </a>
      </td>
      <td>
        <code>{escapeControl(id)}</code>
      </td>
      <td>{queryCount}</td>
      <td>{escapeControl(profile.upstream_group || "—")}</td>
      <td>
        {allows?.self_service ? (
          <State tone="green">Up to {escapeControl(allows.max_duration ?? "1d")}</State>
        ) : (
          <State tone="gray">Off</State>
        )}
      </td>
      <td>{assignmentLabel}</td>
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

function matchesProfileSearch(p: ProfileDef, needle: string): boolean {
  if (!needle) return true;
  return [p.id, p.name, p.dns_name, p.upstream_group]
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
  const usageQuery = useUnifiProfileUsage();
  const totalsQuery = useLogTotals({ ...rangeParams, most: true }, { keepPrevious: Boolean(range.hours) });
  const profiles = useMemo(() => profilesQuery.data ?? [], [profilesQuery.data]);
  const usageByProfile = useMemo(
    () => new Map((usageQuery.data ?? []).map((u) => [u.profile, u])),
    [usageQuery.data],
  );
  const topProfiles = useMemo(() => totalsQuery.data?.most?.profiles ?? [], [totalsQuery.data?.most?.profiles]);
  const truncatedTopProfiles = topProfiles.length >= 100;
  const countsByProfile = useMemo(() => {
    const map = new Map<string, number>();
    for (const item of topProfiles) map.set(item.key, item.count);
    return map;
  }, [topProfiles]);

  const needle = search.trim().toLowerCase();
  const visible = useMemo(() => profiles.filter((p) => matchesProfileSearch(p, needle)), [profiles, needle]);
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
        <button type="button" className="action primary" onClick={() => go("profiles", "new")}>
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
      {truncatedTopProfiles && (
        <div className="log-gap">
          <Note title="Showing top 100 active profiles">
            <p>Query counts are available for the top 100 active profiles; open any profile to inspect its exact totals.</p>
          </Note>
        </div>
      )}

      <div className="grid-scroll">
        <table aria-label="Profiles" className="grid profiles">
          <thead>
            <tr>
              <th>Profile</th>
              <th>ID</th>
              <th>Queries ({rangeLabel(range)})</th>
              <th>Upstream group</th>
              <th>Temporary allows</th>
              <th>Assignments</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((p) => {
              const id = p.id ?? "";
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
                  usage={usageByProfile.get(id)}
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
          {formatProfilesFooter(visible.length, profiles.length, activeCount, truncatedTopProfiles, range)}
        </output>
      </footer>
    </>
  );
}

function ProfileAssignmentsPanel({ usage, go }: { usage: ProfileUsage | undefined; go: Go }) {
  if (!usage || (usage.bindings.length === 0 && usage.members.length === 0)) {
    return (
      <Section title="Assignments">
        <p>No UniFi networks, clients or devices currently reference this profile.</p>
      </Section>
    );
  }
  return (
    <>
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
            const page = m.kind === "device_tag" ? "unifi" : "clients";
            const id =
              m.kind === "device_tag"
                ? encodeUnifiDeviceId(m.edge, m.mac)
                : encodeClientKey(m.edge, m.mac);
            return (
              <LinkRow
                key={`${m.edge}:${m.kind}:${m.mac}:${m.role}`}
                go={go}
                page={page}
                id={id}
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

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function buildProfileStoredBody(
  baseStored: Record<string, unknown>,
  fields: {
    id: string;
    name: string;
    dns_name: string;
    colour: ProfileDef["colour"];
    upstream_group: string;
    block: string[];
    allow: string[];
    forward_zones: string[];
    selfService: boolean;
    allowIps: boolean;
    maxDuration: string;
  },
  initialAllows: { self_service: boolean; ips: boolean; max_duration: string },
): ProfileDef {
  const out: Record<string, unknown> = {
    ...baseStored,
    id: fields.id,
    name: fields.name,
    dns_name: fields.dns_name,
    colour: fields.colour,
    upstream_group: fields.upstream_group,
    block: fields.block,
    allow: fields.allow,
    forward_zones: fields.forward_zones,
  };
  const existingTa = isPlainObject(baseStored.temporary_allows) ? { ...baseStored.temporary_allows } : {};
  const nextTa: Record<string, unknown> = { ...existingTa };
  if (fields.selfService !== initialAllows.self_service || Object.hasOwn(existingTa, "self_service")) {
    nextTa.self_service = fields.selfService;
  }
  if (fields.allowIps !== initialAllows.ips || Object.hasOwn(existingTa, "ips")) {
    nextTa.ips = fields.allowIps;
  }
  if (fields.maxDuration !== initialAllows.max_duration || Object.hasOwn(existingTa, "max_duration")) {
    nextTa.max_duration = fields.maxDuration;
  }
  if (Object.keys(nextTa).length > 0) {
    out.temporary_allows = nextTa;
  } else {
    Reflect.deleteProperty(out, "temporary_allows");
  }
  return out;
}

function validateProfileSubmission(input: {
  isNew: boolean;
  finalId: string;
  trimmedName: string;
  upstreamGroup: string;
  maxDuration: string;
}): Record<string, string> {
  const errs: Record<string, string> = {};
  if (!input.trimmedName) errs.name = "Profile name is required.";
  if (input.isNew) {
    if (input.finalId === "none" || input.finalId.endsWith("-all")) {
      errs.id = "The profile ID 'none' and IDs ending in '-all' are reserved.";
    } else if (!isProfileId(input.finalId)) {
      errs.id = "Use lowercase letters, digits and hyphens.";
    }
    if (!input.upstreamGroup.trim()) {
      errs.upstream_group = "Select an upstream group.";
    }
  }
  const durErr = validateMaxDuration(input.maxDuration);
  if (durErr) errs["temporary_allows.max_duration"] = durErr;
  return errs;
}

async function composeProfileUpdate(
  finalId: string,
  fieldPayload: Parameters<typeof buildProfileStoredBody>[1],
  initialAllows: Parameters<typeof buildProfileStoredBody>[2],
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
  if (!forceOverwrite && (!currentRevision || currentRevision !== baseRevision || !deepEqual(currentStored, baseStored))) {
    throw new StaleEntity(current);
  }
  const composedBody = buildProfileStoredBody(
    isPlainObject(currentStored) ? currentStored : {},
    fieldPayload,
    initialAllows,
  );
  return {
    body: composedBody,
    revision: forceOverwrite ? (currentRevision ?? undefined) : (baseRevision ?? undefined),
  };
}

interface ProfileDraft {
  baseRevision: string | null;
  baseStored: unknown;
  baseAllows: { self_service: boolean; ips: boolean; max_duration: string };
  name: string;
  dnsName: string;
  colour: string;
  upstreamGroup: string | null;
  blockBundles: string[];
  allowBundles: string[];
  forwardZones: string[];
  selfService: boolean;
  allowIps: boolean;
  maxDuration: string;
}

function formatZoneOptionMeta(zone: ForwardZoneDef, groupName: string): string {
  const parts: string[] = [];
  if (zone.id && zone.id !== zone.zone) parts.push(escapeControl(zone.id));
  if (groupName) parts.push(escapeControl(groupName));
  return parts.join(" · ");
}

function ProfileForwardZonesField({
  forwardZones,
  zones,
  groups,
  zonesPending,
  zonesError,
  onRetryZones,
  fieldError,
  onChange,
  go,
}: Readonly<{
  forwardZones: readonly string[];
  zones: readonly ForwardZoneDef[];
  groups: readonly UpstreamGroupDef[];
  zonesPending: boolean;
  zonesError: unknown;
  onRetryZones: () => void;
  fieldError?: string;
  onChange: (next: string[]) => void;
  go: Go;
}>) {
  const groupNames = useMemo(
    () => new Map(groups.map((g) => [g.id ?? "", g.name || g.id || ""])),
    [groups],
  );
  const loadedZoneIds = useMemo(() => new Set(zones.map((z) => z.id ?? "")), [zones]);
  const unavailableSelected =
    !zonesPending && !zonesError
      ? Array.from(new Set(forwardZones.filter((zid) => !loadedZoneIds.has(zid))))
      : [];

  function toggleZone(zid: string, checked: boolean) {
    if (checked) {
      onChange(forwardZones.includes(zid) ? [...forwardZones] : [...forwardZones, zid]);
    } else {
      onChange(forwardZones.filter((x) => x !== zid));
    }
  }

  return (
    <fieldset className="field">
      <legend>
        <SettingLabel
          label="Forward zones"
          help="Route matching domains and subdomains to their own upstream groups. Forwarded queries bypass block and allow bundles, lookup providers, and response checks."
        />
      </legend>
      {zonesPending && zones.length === 0 && <p>Loading forward zones…</p>}
      {Boolean(zonesError) && zones.length === 0 && (
        <Note
          severity="warning"
          title="Could not load forward zones"
          action={
            <button type="button" className="text-link" onClick={onRetryZones}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(zonesError)}</p>
        </Note>
      )}
      {!zonesPending && !zonesError && zones.length === 0 && (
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
              onChange={(e) => toggleZone(zid, e.target.checked)}
            />
            <span>
              {escapeControl(z.zone || zid)}
              {meta && <small> · {meta}</small>}
            </span>
          </label>
        );
      })}
      {unavailableSelected.map((zid) => (
        <label key={`missing-${zid}`} className="row">
          <input type="checkbox" checked onChange={(e) => toggleZone(zid, e.target.checked)} />
          <span>
            {escapeControl(zid)}
            <small> · Unavailable</small>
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

function ProfileEditorForm({
  profile,
  resolved,
  onReloadResolved,
  isNew,
  groups,
  bundles,
  zones,
  zonesPending,
  zonesError,
  onRetryZones,
  go,
  dismiss,
}: {
  profile: ProfileDef | undefined;
  resolved: ResolvedView | undefined;
  onReloadResolved?: () => void;
  isNew: boolean;
  groups: UpstreamGroupDef[];
  bundles: BundleDef[];
  zones: ForwardZoneDef[];
  zonesPending: boolean;
  zonesError: unknown;
  onRetryZones: () => void;
  go: Go;
  dismiss: () => void;
}) {
  const { notify } = useLiveSession();
  const saveProfile = useSaveEntity("profiles");
  const deleteProfile = useDeleteEntity("profiles");
  const effectiveSource = useMemo<Partial<ProfileDef> | undefined>(
    () => (isPlainObject(resolved?.effective) ? resolved.effective : profile),
    [resolved?.effective, profile],
  );
  const vals = useMemo(() => valuesOf(effectiveSource), [effectiveSource]);
  const loadedStored = useMemo(() => withoutSystem(resolved?.stored), [resolved?.stored]);
  const loadedRevision = resolved?.revision ?? null;
  const savedMaxDuration = vals.temporary_allows.max_duration ?? "1d";

  const [id, setId] = useState(vals.id);
  const [idTouched, setIdTouched] = useState(false);
  const [draft, setDraft] = useState<ProfileDraft | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [conflict, setConflict] = useState<string | null>(null);

  function patchDraft(patch: Partial<Omit<ProfileDraft, "baseRevision" | "baseStored" | "baseAllows">>) {
    setDraft((prev) => {
      const base: ProfileDraft = prev ?? {
        baseRevision: loadedRevision,
        baseStored: loadedStored,
        baseAllows: {
          self_service: vals.temporary_allows.self_service,
          ips: vals.temporary_allows.ips,
          max_duration: savedMaxDuration,
        },
        name: vals.name,
        dnsName: vals.dns_name,
        colour: vals.colour,
        upstreamGroup: null,
        blockBundles: vals.block,
        allowBundles: vals.allow,
        forwardZones: vals.forward_zones,
        selfService: vals.temporary_allows.self_service,
        allowIps: vals.temporary_allows.ips,
        maxDuration: savedMaxDuration,
      };
      return { ...base, ...patch };
    });
  }

  const name = draft?.name ?? vals.name;
  const dnsName = draft?.dnsName ?? vals.dns_name;
  const colour = draft?.colour ?? vals.colour;
  const upstreamGroup = draft?.upstreamGroup ?? (isNew ? (groups[0]?.id ?? "") : vals.upstream_group);
  const blockBundles = draft?.blockBundles ?? vals.block;
  const allowBundles = draft?.allowBundles ?? vals.allow;
  const forwardZones = draft?.forwardZones ?? vals.forward_zones;
  const selfService = draft?.selfService ?? vals.temporary_allows.self_service;
  const allowIps = draft?.allowIps ?? vals.temporary_allows.ips;
  const maxDuration = draft?.maxDuration ?? savedMaxDuration;

  const dirty =
    isNew ||
    (draft !== null &&
      (name !== vals.name ||
        dnsName !== vals.dns_name ||
        colour !== vals.colour ||
        upstreamGroup !== vals.upstream_group ||
        JSON.stringify(blockBundles) !== JSON.stringify(vals.block) ||
        JSON.stringify(allowBundles) !== JSON.stringify(vals.allow) ||
        JSON.stringify(forwardZones) !== JSON.stringify(vals.forward_zones) ||
        selfService !== vals.temporary_allows.self_service ||
        allowIps !== vals.temporary_allows.ips ||
        maxDuration !== savedMaxDuration));

  async function submit(forceOverwrite = false) {
    setFieldErrors({});
    setConflict(null);
    const finalId = (isNew ? id : vals.id).trim().toLowerCase();
    const trimmedName = name.trim();
    const trimmedDns = (dnsName.trim() || finalId).toLowerCase();
    const errs = validateProfileSubmission({ isNew, finalId, trimmedName, upstreamGroup, maxDuration });
    if (Object.keys(errs).length > 0) {
      setFieldErrors(errs);
      throw new Error("Fix the highlighted fields before saving.");
    }

    const normalizedDuration = maxDuration.trim() === "0" ? "0s" : maxDuration.trim();
    const fieldPayload = {
      id: finalId,
      name: trimmedName,
      dns_name: trimmedDns,
      colour: colour as ProfileDef["colour"],
      upstream_group: upstreamGroup,
      block: blockBundles,
      allow: allowBundles,
      forward_zones: forwardZones,
      selfService,
      allowIps,
      maxDuration: normalizedDuration,
    };
    const baseRevision = draft?.baseRevision ?? loadedRevision;
    const baseStored = draft ? draft.baseStored : loadedStored;
    const initialAllows = draft?.baseAllows ?? {
      self_service: vals.temporary_allows.self_service,
      ips: vals.temporary_allows.ips,
      max_duration: savedMaxDuration,
    };

    try {
      if (isNew) {
        const body = buildProfileStoredBody({}, fieldPayload, initialAllows);
        await saveProfile.mutateAsync({ body });
        setDraft(null);
        notify("Profile created");
        go("profiles", finalId);
        return;
      }
      if (!forceOverwrite && !baseRevision) {
        throw new Error("Profile revision is unavailable; reload before saving.");
      }
      const placeholderBody = buildProfileStoredBody(
        isPlainObject(baseStored) ? baseStored : {},
        fieldPayload,
        initialAllows,
      );
      await saveProfile.mutateAsync({
        id: finalId,
        body: placeholderBody,
        compose: () =>
          composeProfileUpdate(finalId, fieldPayload, initialAllows, baseRevision, baseStored, forceOverwrite),
      });
      setDraft(null);
      notify("Profile saved");
    } catch (e) {
      if (e instanceof StaleEntity || (e instanceof ApiError && e.status === 409)) {
        setConflict(errorMessage(e));
        throw new Error(errorMessage(e), { cause: e });
      }
      const fb = mapWriteError(e);
      if (Object.keys(fb.fields).length > 0) setFieldErrors(fb.fields);
      throw new Error(fb.message, { cause: e });
    }
  }

  const groupOptions = groups.map((g) => ({ value: g.id ?? "", label: g.name || g.id || "" }));
  const blockOptions = bundles.filter((b) => (b.purpose ?? "block") === "block");
  const allowOptions = bundles.filter((b) => b.purpose === "allow");

  return (
    <>
      <Section title={isNew ? "New profile" : "Profile settings"}>
        {conflict && (
          <Note severity="warning" title="Profile changed elsewhere">
            <p>{conflict}</p>
            <div className="live-banner-actions">
              {onReloadResolved && (
                <button
                  type="button"
                  className="action secondary"
                  onClick={() => {
                    onReloadResolved();
                    setDraft(null);
                    setFieldErrors({});
                    setConflict(null);
                  }}
                >
                  Reload
                </button>
              )}
              <button type="button" className="action primary" onClick={() => void submit(true)}>
                Save mine over it
              </button>
            </div>
          </Note>
        )}
        <InlineEdit
          dirty={dirty}
          cancel={() => {
            if (isNew) {
              dismiss();
              return;
            }
            setDraft(null);
            setFieldErrors({});
            setConflict(null);
          }}
          apply={() => submit(false)}
          submit={isNew ? "Create profile" : "Apply Changes"}
        >
          <label className="field">
            Name
            <SettingInput
              aria-label="Profile name"
              value={name}
              placeholder="Kids"
              onChange={(e) => {
                const next = e.target.value;
                if (isNew && !idTouched) {
                  const slug = profileIdFromName(next);
                  setId(slug);
                  patchDraft({ name: next, dnsName: slug });
                } else {
                  patchDraft({ name: next });
                }
              }}
            />
            {fieldErrors.name && <span className="field-error">{fieldErrors.name}</span>}
          </label>
          {isNew ? (
            <label className="field">
              Immutable profile ID (used in Picket:Default:&lt;id&gt; and Picket:Allow:&lt;id&gt;)
              <SettingInput
                aria-label="Profile ID"
                value={id}
                placeholder="kids"
                onChange={(e) => {
                  setIdTouched(true);
                  setId(e.target.value);
                }}
              />
              {fieldErrors.id && <span className="field-error">{fieldErrors.id}</span>}
            </label>
          ) : (
            <FactList
              rows={[
                {
                  label: "Immutable ID",
                  value: (
                    <>
                      <code>Picket:Default:{escapeControl(vals.id)}</code> ·{" "}
                      <code>Picket:Allow:{escapeControl(vals.id)}</code>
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
              value={dnsName}
              onChange={(e) => patchDraft({ dnsName: e.target.value })}
            />
            {fieldErrors.dns_name && <span className="field-error">{fieldErrors.dns_name}</span>}
          </label>
          <div className="field">
            Colour
            <Choice
              label="Profile colour"
              value={colour}
              options={COLOURS.map((c) => ({ value: c, label: c }))}
              onChange={(v) => patchDraft({ colour: v })}
            />
          </div>
          {groupOptions.length > 0 && (
            <div className="field">
              Upstream group
              <Choice
                label="Upstream group"
                value={upstreamGroup}
                options={groupOptions}
                onChange={(v) => patchDraft({ upstreamGroup: v })}
              />
              {fieldErrors.upstream_group && <span className="field-error">{fieldErrors.upstream_group}</span>}
            </div>
          )}
          {groupOptions.length === 0 && fieldErrors.upstream_group && (
            <span className="field-error">{fieldErrors.upstream_group}</span>
          )}
          <ProfileForwardZonesField
            forwardZones={forwardZones}
            zones={zones}
            groups={groups}
            zonesPending={zonesPending}
            zonesError={zonesError}
            onRetryZones={onRetryZones}
            fieldError={fieldErrors.forward_zones}
            onChange={(next) => {
              patchDraft({ forwardZones: next });
              setFieldErrors((prev) => {
                if (!Object.hasOwn(prev, "forward_zones")) return prev;
                const copy = { ...prev };
                Reflect.deleteProperty(copy, "forward_zones");
                return copy;
              });
            }}
            go={go}
          />
          {blockOptions.length > 0 && (
            <fieldset className="field">
              <legend>Block bundles</legend>
              {blockOptions.map((b) => {
                const bid = b.id ?? "";
                const checked = blockBundles.includes(bid);
                return (
                  <label key={bid} className="row">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={(e) =>
                        patchDraft({
                          blockBundles: e.target.checked
                            ? [...blockBundles, bid]
                            : blockBundles.filter((x) => x !== bid),
                        })
                      }
                    />
                    <span>{escapeControl(b.name || bid)}</span>
                  </label>
                );
              })}
            </fieldset>
          )}
          {allowOptions.length > 0 && (
            <fieldset className="field">
              <legend>Allow bundles</legend>
              {allowOptions.map((b) => {
                const bid = b.id ?? "";
                const checked = allowBundles.includes(bid);
                return (
                  <label key={bid} className="row">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={(e) =>
                        patchDraft({
                          allowBundles: e.target.checked
                            ? [...allowBundles, bid]
                            : allowBundles.filter((x) => x !== bid),
                        })
                      }
                    />
                    <span>{escapeControl(b.name || bid)}</span>
                  </label>
                );
              })}
            </fieldset>
          )}
          <Toggle
            label="Allow self-service temporary allows"
            value={selfService}
            onChange={(v) => patchDraft({ selfService: v })}
          />
          <Toggle
            label="Allow temporary IP address bypasses"
            value={allowIps}
            onChange={(v) => patchDraft({ allowIps: v })}
          />
          <label className="field">
            Maximum temporary allow duration (1m–72h, or 0 to deny)
            <SettingInput
              aria-label="Maximum temporary allow duration"
              value={maxDuration}
              placeholder="1d"
              onChange={(e) => patchDraft({ maxDuration: e.target.value })}
            />
            {fieldErrors["temporary_allows.max_duration"] && (
              <span className="field-error">{fieldErrors["temporary_allows.max_duration"]}</span>
            )}
          </label>
        </InlineEdit>
      </Section>

      {!isNew && profile && !profile.system && (
        <div className="delete-row">
          <Action
            danger
            label="Delete profile"
            title="Delete this profile?"
            submit="Delete profile"
            apply={async () => {
              try {
                await deleteProfile.mutateAsync(vals.id);
                go("profiles");
                notify("Profile deleted");
              } catch (e) {
                throw new Error(mapWriteError(e).message, { cause: e });
              }
            }}
          >
            <p>
              Delete <strong>{escapeControl(vals.name || vals.id)}</strong>? Core refuses deletion while any network
              binding still references this profile.
            </p>
          </Action>
        </div>
      )}
    </>
  );
}

function ProfileActivitySection({
  profileId,
  range,
  onRangeChange,
}: Readonly<{
  profileId: string;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
}>) {
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const keepPrevious = Boolean(range.hours);
  const reachQuery = useProfileReach(profileId, rangeParams, undefined, { keepPrevious });
  const totalsQuery = useLogTotals({ ...rangeParams, profile: profileId, most: true }, { keepPrevious });
  const reach = reachQuery.data;
  const totals = totalsQuery.data;

  let activityContent: ReactNode;
  if (totalsQuery.error) {
    activityContent = (
      <RangeErrorNote
        error={totalsQuery.error}
        title="Could not load profile activity"
        onRetry={() => void totalsQuery.refetch()}
        onResetRange={onRangeChange}
      />
    );
  } else if (totalsQuery.isPending || !totals) {
    activityContent = <p>Loading profile DNS activity…</p>;
  } else {
    activityContent = <LiveDecisionSummary totals={totals} range={range} summaryLabel="Profile DNS activity" />;
  }

  return (
    <>
      <Section title="Profile overview" action={<small>{rangeLabel(range)}</small>}>
        {reachQuery.error && (
          <RangeErrorNote
            error={reachQuery.error}
            title="Could not load profile reach"
            onRetry={() => void reachQuery.refetch()}
            onResetRange={onRangeChange}
          />
        )}
        <ClippedRangeNote range={reach?.range} />
        <FactList
          rows={[
            { label: "Active devices reached", value: formatOptionalMetric(reach?.devices_total, reachQuery.isPending) },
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
      <Section title="DNS activity" action={<small>{rangeLabel(range)}</small>}>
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
  resolvedQuery,
  groups,
  bundles,
  zones,
  zonesPending,
  zonesError,
  onRetryZones,
  go,
  dismiss,
}: Readonly<{
  profileId: string;
  profile: ProfileDef;
  resolvedQuery: ReturnType<typeof useProfileResolved>;
  groups: UpstreamGroupDef[];
  bundles: BundleDef[];
  zones: ForwardZoneDef[];
  zonesPending: boolean;
  zonesError: unknown;
  onRetryZones: () => void;
  go: Go;
  dismiss: () => void;
}>) {
  if (resolvedQuery.isPending) return <p>Loading profile settings…</p>;
  if (resolvedQuery.error) {
    return (
      <Note severity="critical" title="Could not load profile settings">
        <p>{errorMessage(resolvedQuery.error)}</p>
        <div className="live-banner-actions">
          <button type="button" className="action secondary" onClick={() => void resolvedQuery.refetch()}>
            Retry
          </button>
        </div>
      </Note>
    );
  }
  return (
    <ProfileEditorForm
      key={profile.id ?? profileId}
      profile={profile}
      resolved={resolvedQuery.data}
      onReloadResolved={() => void resolvedQuery.refetch()}
      isNew={false}
      groups={groups}
      bundles={bundles}
      zones={zones}
      zonesPending={zonesPending}
      zonesError={zonesError}
      onRetryZones={onRetryZones}
      go={go}
      dismiss={dismiss}
    />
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

function ProfileActiveTrials({
  profile,
  bundles,
  profiles,
}: Readonly<{
  profile: ProfileDef;
  bundles: readonly BundleDef[];
  profiles: readonly ProfileDef[];
}>) {
  const trialIds = profile.trial_bundles ?? [];
  if (!profile.id || trialIds.length === 0) return null;
  const activeBundles = bundles.filter(
    (b): b is BundleDef & { id: string } => typeof b.id === "string" && trialIds.includes(b.id),
  );
  if (activeBundles.length === 0) return null;
  const ownedProfile = profile as ProfileDef & { id: string };
  return (
    <>
      {activeBundles.map((bundle) => (
        <LiveBundleTrialCard
          key={`${bundle.id}:${ownedProfile.id}`}
          profile={ownedProfile}
          bundle={bundle}
          bundles={bundles}
          profiles={profiles}
        />
      ))}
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
}: {
  profileId: string;
  tab: string;
  setTab: SelectTab;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
  dismiss: () => void;
}) {
  const isNew = profileId === "new";
  const profilesQuery = useEntities("profiles");
  const resolvedQuery = useProfileResolved(isNew ? undefined : profileId);
  const groupsQuery = useEntities("upstream-groups");
  const bundlesQuery = useEntities("bundles");
  const zonesQuery = useEntities("forward-zones");
  const usageQuery = useUnifiProfileUsage(isNew ? undefined : profileId);

  const profile = isNew ? undefined : profilesQuery.data?.find((p) => p.id === profileId);
  const usage = isNew ? undefined : usageQuery.data?.find((u) => u.profile === profileId);
  const groups = groupsQuery.data ?? [];
  const bundles = bundlesQuery.data ?? [];
  const zones = zonesQuery.data ?? [];
  const retryZones = () => void zonesQuery.refetch();

  if (isNew) {
    return (
      <>
        <div className="panel-head">
          <strong>New profile</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <ProfileEditorForm
              profile={undefined}
              resolved={undefined}
              isNew
              groups={groups}
              bundles={bundles}
              zones={zones}
              zonesPending={zonesQuery.isPending}
              zonesError={zonesQuery.error}
              onRetryZones={retryZones}
              go={go}
              dismiss={dismiss}
            />
          </div>
        </div>
      </>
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
            <p>Loading profile…</p>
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
    <>
      <Identity icon={<ShieldCheck size={22} />} title={title}>
        <code>{escapeControl(profileId)}</code>
        {profile.system && <> · System profile</>}
      </Identity>
      <Section title="Profile details">
        <FactList
          rows={[
            { label: "UniFi default group/tag", value: <code>Picket:Default:{escapeControl(profileId)}</code> },
            { label: "UniFi allow group/tag", value: <code>Picket:Allow:{escapeControl(profileId)}</code> },
            { label: "DNS name", value: escapeControl(profile.dns_name || profileId) },
            { label: "Upstream group", value: escapeControl(profile.upstream_group || "—") },
            { label: "Forward zones", value: fmt(profile.forward_zones?.length ?? 0) },
            { label: "Block bundles", value: fmt(profile.block?.length ?? 0) },
            { label: "Allow bundles", value: fmt(profile.allow?.length ?? 0) },
            {
              label: "Self-service temporary allows",
              value: profile.temporary_allows?.self_service
                ? `Enabled (max ${escapeControl(profile.temporary_allows.max_duration ?? "1d")})`
                : "Disabled",
            },
          ]}
        />
      </Section>
      <ProfileForwardZonesSection
        zoneIds={profile.forward_zones ?? []}
        zones={zones}
        groups={groups}
        zonesPending={zonesQuery.isPending}
        go={go}
      />
      <ProfileActivitySection profileId={profileId} range={range} onRangeChange={onRangeChange} />
      <ProfileActiveTrials profile={profile} bundles={bundles} profiles={profilesQuery.data ?? []} />
    </>
  );

  const settingsContent = (
    <ProfileSettingsTabContent
      profileId={profileId}
      profile={profile}
      resolvedQuery={resolvedQuery}
      groups={groups}
      bundles={bundles}
      zones={zones}
      zonesPending={zonesQuery.isPending}
      zonesError={zonesQuery.error}
      onRetryZones={retryZones}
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
        <Panels
          tab={tab}
          setTab={setTab}
          items={[
            { label: "Overview", content: overview },
            { label: "Settings", content: settingsContent },
            { label: "Assignments", content: <ProfileAssignmentsPanel usage={usage} go={go} /> },
          ]}
        />
      </div>
    </>
  );
}
