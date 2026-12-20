import { useMemo, useState } from "react";
import { Plus, Route, X } from "lucide-react";
import { StaleEntity, errorMessage } from "@/api/errors";
import { useReferences } from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import type { ForwardZoneDef, Outcome, ProfileDef, UpstreamGroupDef } from "@/api/types";
import { zoneUsers } from "@/features/network/references";
import { isSlug, slugFromName } from "@/lib/ids";
import { ZONE_FALLBACK, label as termLabel, options as termOptions } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  Choice,
  FactList,
  Identity,
  InlineEdit,
  ListSearch,
  Note,
  Panels,
  Section,
  SettingLabel,
  editMark,
  type Dependency,
} from "../../console/primitives";
import { CREATE_ID, countLabel, lowerLabel, pages, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { classifyLiveDnsGroups } from "./dns-groups";
import { omitKey } from "./helpers";
import { NestedCreateDialog } from "./nested-create";
import { useLiveSession } from "./provider";
import {
  EntityConflictBanner,
  InspectorErrorState,
  LiveDeleteSection,
  LiveReferences,
  liveCountText,
  shouldSelectLiveRow,
} from "./references";
import { mapWriteError, type WriteFeedback } from "./write-feedback";

type ZoneFallback = NonNullable<ForwardZoneDef["fallback"]>;

function isZoneFallback(value: string): value is ZoneFallback {
  return value === "none" || value === "default";
}

function zoneFallbackOf(zone?: ForwardZoneDef): ZoneFallback {
  return zone?.fallback === "default" ? "default" : "none";
}

function normalizeZoneInput(raw: string): string {
  const trimmed = raw.trim();
  let end = trimmed.length;
  while (end > 0 && trimmed[end - 1] === ".") {
    end -= 1;
  }
  return trimmed.slice(0, end);
}

function validateZoneName(raw: string): string | null {
  const normalized = normalizeZoneInput(raw);
  if (!normalized) {
    return "Enter a DNS zone, such as home.arpa or 2.0.192.in-addr.arpa.";
  }
  if (normalized !== normalized.toLowerCase()) {
    return "Use lowercase letters, such as home.arpa or 2.0.192.in-addr.arpa.";
  }
  if (normalized.length > 253) {
    return "DNS zone must be at most 253 characters.";
  }
  const labels = normalized.split(".");
  if (labels.some((part) => part.length === 0 || part.length > 63 || !/^[a-z0-9_-]+$/.test(part))) {
    return "Enter a valid lowercase DNS zone (letters, digits, hyphens or underscores separated by dots).";
  }
  return null;
}

function formatZoneProfileCount(
  zoneId: string,
  profiles: ProfileDef[] | undefined,
  isPending: boolean,
  isError: boolean,
): string {
  if (profiles !== undefined) {
    const count = zoneUsers(zoneId, profiles).length;
    return count === 0 ? "Unused" : countLabel(count, "profile");
  }
  if (isError) return "—";
  return isPending ? "…" : "Unused";
}

export function LiveForwardZonesPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  onSearchChange,
  go,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
  go: Go;
}>) {
  const zonesQuery = useEntities("forward-zones");
  const groupsQuery = useEntities("upstream-groups");
  const profilesQuery = useEntities("profiles");

  const allZones = useMemo(() => zonesQuery.data ?? [], [zonesQuery.data]);
  const groupNameById = useMemo(
    () => new Map((groupsQuery.data ?? []).map((g) => [g.id ?? "", g.name || g.id || ""])),
    [groupsQuery.data],
  );
  const needle = search.trim().toLowerCase();

  const visible = useMemo(() => {
    if (!needle) return allZones;
    return allZones.filter((z) => {
      const groupName = z.group ? (groupNameById.get(z.group) ?? "") : "";
      return [z.zone, z.id, z.group, groupName]
        .filter((v): v is string => typeof v === "string")
        .some((v) => v.toLowerCase().includes(needle));
    });
  }, [allZones, groupNameById, needle]);

  return (
    <>
      <div className="list-toolbar">
        <ListSearch
          label={"Search " + lowerLabel(pages.zones)}
          placeholder="Filter forward zones by domain, ID, or group"
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
        <button type="button" className="action primary" onClick={() => go("zones", CREATE_ID)}>
          <Plus size={15} />
          New forward zone
        </button>
      </div>
      {zonesQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load forward zones">
            <p>{errorMessage(zonesQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void zonesQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      <div className="grid-scroll">
        <table aria-label="Forward zones" className="grid">
          <thead>
            <tr>
              <th>Zone</th>
              <th>Upstream group</th>
              <th className="col-secondary">Fallback</th>
              <th className="col-secondary">Profiles</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((z) => {
              const id = z.id ?? "";
              const groupId = z.group ?? "";
              const groupLabel = groupId ? escapeControl(groupNameById.get(groupId) ?? groupId) : "—";
              const fallback = zoneFallbackOf(z);
              return (
                <tr
                  key={id}
                  aria-selected={selectedId === id || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(id);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(id)}>
                      <Route size={16} />
                      <span>{escapeControl(z.zone || id)}</span>
                    </a>
                  </td>
                  <td>{groupLabel}</td>
                  <td className="col-secondary">{termLabel(ZONE_FALLBACK, fallback)}</td>
                  <td className="col-secondary">
                    {formatZoneProfileCount(id, profilesQuery.data, profilesQuery.isPending, profilesQuery.isError)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {zonesQuery.isPending && <p className="log-empty">Loading forward zones…</p>}
        {!zonesQuery.isPending && !zonesQuery.error && visible.length === 0 && (
          <p className="log-empty">
            {needle ? "No forward zones match this filter." : "No forward zones configured."}
          </p>
        )}
      </div>
      <footer className="live-pager">
        <output>{liveCountText(visible.length, allZones.length, "forward zone", "forward zones")}</output>
      </footer>
    </>
  );
}

interface ForwardZoneDraft {
  id: string;
  zone: string;
  group: string;
  fallback: ZoneFallback;
}

function draftFromZone(z?: ForwardZoneDef): ForwardZoneDraft {
  return {
    id: z?.id ?? "",
    zone: z?.zone ?? "",
    group: z?.group ?? "",
    fallback: zoneFallbackOf(z),
  };
}

function validateZoneSubmission(input: {
  isNew: boolean;
  id: string;
  zone: string;
  group: string;
}): Record<string, string> {
  const errs: Record<string, string> = {};
  const zoneProblem = validateZoneName(input.zone);
  if (zoneProblem) errs.zone = zoneProblem;

  if (input.isNew && !isSlug(input.id)) {
    errs.id = "ID must start with a lowercase letter or digit and use only a–z, 0–9, - or _.";
  }

  if (!input.group) {
    errs.group = "Choose the upstream group that answers for this zone.";
  }

  return errs;
}

function outcomeWarningMessages(outcome: Outcome | undefined): string[] {
  if (!outcome || !Array.isArray(outcome.warnings)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const issue of outcome.warnings) {
    const msg = typeof issue.message === "string" ? issue.message.trim() : "";
    if (msg && !seen.has(msg)) {
      seen.add(msg);
      out.push(msg);
    }
  }
  return out;
}

function formatSavedNotice(base: string, warnings: readonly string[]): string {
  if (warnings.length === 0) return base;
  const label = warnings.length === 1 ? "warning" : `${warnings.length} warnings`;
  return `${base} (with ${label}: ${warnings.join("; ")})`;
}

function mapZoneWriteFields(mapped: WriteFeedback): Record<string, string> {
  const next = { ...mapped.fields };
  if (!next.group) {
    const groupIssue = mapped.issues?.find(
      (issue) => issue.severity === "error" && issue.entity === "upstream_group",
    );
    const proxyMessage = groupIssue?.message ?? next.proxy;
    if (proxyMessage) next.group = proxyMessage;
  }
  return next;
}

function groupOptionsOf(
  groups: readonly UpstreamGroupDef[],
  currentGroup: string,
  groupsError: boolean,
  groupsPending: boolean,
): { value: string; label: string }[] {
  const options = groups.map((g) => {
    const gid = g.id ?? "";
    return { value: gid, label: escapeControl(g.name || gid) };
  });
  if (currentGroup && !groups.some((g) => g.id === currentGroup)) {
    let label = `${escapeControl(currentGroup)} (missing)`;
    if (groupsError) {
      label = `${escapeControl(currentGroup)} (unavailable — choices failed to load)`;
    } else if (groupsPending) {
      label = escapeControl(currentGroup);
    }
    options.push({ value: currentGroup, label });
  }
  return options;
}

function ForwardZoneForm({
  existing,
  onSaved,
  onCancel,
}: Readonly<{
  existing?: ForwardZoneDef;
  onSaved: (id: string, warnings: string[]) => void;
  onCancel: () => void;
}>) {
  const { notify } = useLiveSession();
  const saveZone = useSaveEntity("forward-zones");
  const groupsQuery = useEntities("upstream-groups");
  const profilesQuery = useEntities("profiles");
  const upstreamsQuery = useEntities("upstreams");
  const proxiesQuery = useEntities("proxies");
  const edgesQuery = useEdges();

  const isNew = !existing;
  const [edits, setEdits] = useState<ForwardZoneDraft | null>(null);
  const [editBase, setEditBase] = useState<ForwardZoneDef | undefined>(undefined);
  const [idEdited, setIdEdited] = useState(false);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const [savedWarnings, setSavedWarnings] = useState<string[]>([]);
  const [staleEntity, setStaleEntity] = useState<StaleEntity<ForwardZoneDef> | null>(null);
  const [groupCreateReq, setGroupCreateReq] = useState<Dependency | null>(null);

  const savedDraft = draftFromZone(existing);
  const draft = edits ?? savedDraft;
  const baseZone = editBase ?? existing;
  const baseDraft = draftFromZone(baseZone);

  const { id, zone, group, fallback } = draft;
  const hasNewInput = Boolean(zone || id || group || fallback !== "none");
  const dirty = isNew
    ? true
    : edits !== null &&
      (zone !== baseDraft.zone || group !== baseDraft.group || fallback !== baseDraft.fallback);

  const edges = useMemo(() => edgesQuery.data ?? [], [edgesQuery.data]);
  const isAssignedToProfile = useMemo(() => {
    const existingId = existing?.id;
    if (!existingId) return false;
    return (profilesQuery.data ?? []).some((p) => (p.forward_zones ?? []).includes(existingId));
  }, [existing?.id, profilesQuery.data]);
  const edgesRequired = isAssignedToProfile && edges.length > 0;

  const dnsGroups = useMemo(
    () =>
      classifyLiveDnsGroups({
        groups: groupsQuery.data ?? [],
        upstreams: upstreamsQuery.data ?? [],
        proxies: proxiesQuery.data ?? [],
        profiles: profilesQuery.data ?? [],
        edges,
      }),
    [groupsQuery.data, upstreamsQuery.data, proxiesQuery.data, profilesQuery.data, edges],
  );

  const groupOptions = useMemo(
    () => groupOptionsOf(groupsQuery.data ?? [], group, groupsQuery.isError, groupsQuery.isPending),
    [groupsQuery.data, group, groupsQuery.isError, groupsQuery.isPending],
  );
  const fallbackOptions = useMemo(
    () => termOptions(ZONE_FALLBACK).map((opt) => ({ value: opt.value, label: opt.label })),
    [],
  );

  function groupUnavailable(val: string): string | undefined {
    if (!val || val === "$create") return undefined;
    if (groupsQuery.isError || groupsQuery.data === undefined) return undefined;
    if (!groupsQuery.data.some((g) => g.id === val)) return "Missing group";
    if (upstreamsQuery.data === undefined || proxiesQuery.data === undefined) return undefined;
    return dnsGroups.forwardingUnavailable(val, { requireEdges: edgesRequired });
  }

  function clearFieldError(keys: readonly string[]) {
    setFieldErrors((prev) => {
      let next = prev;
      for (const key of keys) {
        if (Object.hasOwn(next, key)) next = omitKey(next, key);
      }
      return next;
    });
  }

  function patchDraft(patch: Partial<ForwardZoneDraft>) {
    setSaveError("");
    setSavedWarnings([]);
    setStaleEntity(null);
    clearFieldError(Object.keys(patch));
    const next = { ...draft, ...patch };
    const matches = (other: ForwardZoneDraft) =>
      next.zone === other.zone && next.group === other.group && next.fallback === other.fallback;
    if (!isNew && (matches(savedDraft) || (edits !== null && matches(baseDraft)))) {
      setEdits(null);
      setEditBase(undefined);
    } else {
      if (edits === null && existing) setEditBase(existing);
      setEdits(next);
    }
  }

  async function applySave(overwrite: boolean) {
    setSaveError("");
    setSavedWarnings([]);
    setFieldErrors({});
    setStaleEntity(null);

    const trimmedId = (existing?.id ?? id).trim();
    const normalizedZone = normalizeZoneInput(zone);
    const trimmedGroup = group.trim();
    const errs = validateZoneSubmission({
      isNew,
      id: trimmedId,
      zone: normalizedZone,
      group: trimmedGroup,
    });
    if (Object.keys(errs).length > 0) {
      setFieldErrors(errs);
      throw new Error("Fix the highlighted fields before saving.");
    }

    const body: ForwardZoneDef = {
      ...baseZone,
      id: trimmedId,
      zone: normalizedZone,
      group: trimmedGroup,
      fallback,
    };

    try {
      const outcome = await saveZone.mutateAsync({
        id: existing?.id,
        body,
        base: overwrite ? undefined : baseZone,
      });
      const warnings = outcomeWarningMessages(outcome);
      setEdits(null);
      setEditBase(undefined);
      setFieldErrors({});
      setSavedWarnings(warnings);
      notify(formatSavedNotice(isNew ? "Forward zone created" : "Forward zone saved", warnings));
      onSaved(trimmedId, warnings);
    } catch (e) {
      const mapped = mapWriteError(e);
      const nextFields = mapZoneWriteFields(mapped);
      if (Object.keys(nextFields).length > 0) setFieldErrors(nextFields);
      if (mapped.staleEntity) {
        setStaleEntity(mapped.staleEntity as StaleEntity<ForwardZoneDef>);
        return;
      }
      throw new Error(mapped.message, { cause: e });
    }
  }

  const resetForm = () => {
    setEdits(null);
    setEditBase(undefined);
    setFieldErrors({});
    setSaveError("");
    setSavedWarnings([]);
    setStaleEntity(null);
    setGroupCreateReq(null);
  };

  return (
    <>
      {savedWarnings.length > 0 && (
        <Note
          severity="warning"
          title={savedWarnings.length === 1 ? "Saved with a warning" : "Saved with warnings"}
          action={
            <button type="button" className="text-link" onClick={() => setSavedWarnings([])}>
              Dismiss
            </button>
          }
        >
          {savedWarnings.map((w) => (
            <p key={w}>{escapeControl(w)}</p>
          ))}
        </Note>
      )}
      <InlineEdit
        dirty={dirty}
        unsaved={isNew ? hasNewInput : dirty}
        error={saveError}
        submit={isNew ? "Create forward zone" : "Apply Changes"}
        cancel={isNew ? onCancel : resetForm}
        apply={() => applySave(false)}
        footerNote={
          staleEntity && (
            <EntityConflictBanner
              title="Forward zone changed elsewhere"
              message={staleEntity.message}
              busy={saveZone.isPending}
              onReload={resetForm}
              onOverwrite={() => void applySave(true).catch((err: unknown) => setSaveError(errorMessage(err)))}
            />
          )
        }
      >
        <div className="field">
          <SettingLabel
            label="DNS zone"
            htmlFor="forward-zone-domain"
            help="Lowercase DNS zone, such as home.arpa, localdomain, or 2.0.192.in-addr.arpa. Matches the zone and all subdomains; trailing dots are stripped."
          />
          <input
            id="forward-zone-domain"
            aria-label="DNS zone"
            spellCheck={false}
            autoComplete="off"
            placeholder="home.arpa"
            value={zone}
            {...editMark(!isNew && zone !== baseDraft.zone)}
            onChange={(e) => {
              const next = e.target.value;
              patchDraft(isNew && !idEdited ? { zone: next, id: slugFromName(next) } : { zone: next });
            }}
          />
          {fieldErrors.zone && (
            <span className="field-error" role="alert">
              {fieldErrors.zone}
            </span>
          )}
        </div>

        {isNew && (
          <div className="field">
            <SettingLabel
              label="ID"
              htmlFor="forward-zone-id"
              help="Unique identifier for this forward zone (lowercase letters, digits, hyphens, or underscores)."
            />
            <input
              id="forward-zone-id"
              aria-label="ID"
              spellCheck={false}
              autoComplete="off"
              placeholder="home-arpa"
              value={id}
              onChange={(e) => {
                setIdEdited(true);
                patchDraft({ id: e.target.value });
              }}
            />
            {fieldErrors.id && (
              <span className="field-error" role="alert">
                {fieldErrors.id}
              </span>
            )}
          </div>
        )}

        <div className="field">
          <SettingLabel
            label="Upstream group"
            help="The upstream group that answers queries for this zone. Both plain DNS and encrypted groups are accepted."
          />
          {groupsQuery.isError && (
            <Note
              severity="warning"
              title="Could not load upstream groups"
              action={
                <button type="button" className="text-link" onClick={() => void groupsQuery.refetch()}>
                  Retry
                </button>
              }
            >
              <p>{errorMessage(groupsQuery.error)}</p>
            </Note>
          )}
          <Choice
            label="Upstream group"
            value={group}
            inherited="Select an upstream group"
            options={groupOptions}
            unavailable={groupUnavailable}
            edited={!isNew && group !== baseDraft.group}
            create={{
              page: "groups",
              open: setGroupCreateReq,
              ...(edgesRequired ? { edgesRequired: true } : {}),
            }}
            onChange={(v) => patchDraft({ group: v })}
          />
          {fieldErrors.group && (
            <span className="field-error" role="alert">
              {fieldErrors.group}
            </span>
          )}
        </div>

        <div className="field">
          <SettingLabel
            label="While the group is down"
            help="Choose whether queries fail with SERVFAIL or fall back to the profile's upstream group when every upstream in this zone's group is unreachable."
          />
          <Choice
            label="While the group is down"
            value={fallback}
            options={fallbackOptions}
            edited={!isNew && fallback !== baseDraft.fallback}
            onChange={(v) => {
              if (isZoneFallback(v)) patchDraft({ fallback: v });
            }}
          />
          <small className="field-description">{ZONE_FALLBACK[fallback]?.help}</small>
        </div>

        {fallback === "default" && (
          <Note severity="warning" title="Private names may reach the profile's usual upstreams">
            <p>
              If this zone's upstream group is unreachable, queries for{" "}
              <code>{escapeControl(normalizeZoneInput(zone) || "this zone")}</code> will be sent to the profile's
              default upstream group.
            </p>
          </Note>
        )}

        {isNew && (
          <Note title="Assign to profiles after creating">
            <p>
              A new forward zone routes nothing until at least one profile selects it in Profile settings. Names in a
              forward zone bypass bundles, lookup providers, and response checks.
            </p>
          </Note>
        )}
      </InlineEdit>

      <NestedCreateDialog request={groupCreateReq} onClose={() => setGroupCreateReq(null)} />
    </>
  );
}

export function LiveForwardZoneInspector({
  zoneId,
  tab,
  setTab,
  go,
  dismiss,
}: Readonly<{
  zoneId: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}>) {
  const { notify } = useLiveSession();
  const isCreate = zoneId === CREATE_ID;
  const zonesQuery = useEntities("forward-zones");
  const groupsQuery = useEntities("upstream-groups");
  const refsQuery = useReferences("forward_zone", zoneId, !isCreate);
  const deleteZone = useDeleteEntity("forward-zones");
  const [createWarnings, setCreateWarnings] = useState<{ id: string; messages: string[] } | null>(null);

  if (isCreate) {
    return (
      <>
        <div className="panel-head">
          <strong>New forward zone</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <ForwardZoneForm
              onSaved={(id, warnings) => {
                setCreateWarnings(warnings.length > 0 ? { id, messages: warnings } : null);
                go("zones", id);
              }}
              onCancel={dismiss}
            />
          </div>
        </div>
      </>
    );
  }

  const zone = zonesQuery.data?.find((z) => z.id === zoneId);
  const groups = groupsQuery.data;
  const activeCreateWarnings = createWarnings?.id === zoneId ? createWarnings.messages : [];

  async function handleDelete() {
    await deleteZone.mutateAsync(zoneId);
    notify("Forward zone deleted");
    go("zones");
  }

  function renderBody() {
    if (zonesQuery.isPending && !zone) return <p>Loading forward zone…</p>;
    if (zonesQuery.isError && !zone) {
      return (
        <InspectorErrorState
          title="Could not load forward zone"
          error={zonesQuery.error}
          onRetry={() => void zonesQuery.refetch()}
        />
      );
    }
    if (!zone) {
      return (
        <Note severity="warning" title="Forward zone not found">
          <p>Core has no forward zone named {escapeControl(zoneId)}.</p>
        </Note>
      );
    }

    const id = zone.id ?? zoneId;
    const groupId = zone.group ?? "";
    const group = groups?.find((g) => g.id === groupId);
    const fallback = zoneFallbackOf(zone);
    const groupValue = groupId ? (
      <a className="text-link" {...go.link("groups", groupId)}>
        {escapeControl(group?.name || groupId)}
      </a>
    ) : (
      "—"
    );

    const overview = (
      <>
        <Identity icon={<Route size={22} />} title={escapeControl(zone.zone || id)}>
          <code>{escapeControl(id)}</code>
          {groupId && (
            <>
              {" · "}
              <span>{escapeControl(group?.name || groupId)}</span>
            </>
          )}
        </Identity>

        {activeCreateWarnings.length > 0 && (
          <Note
            severity="warning"
            title={activeCreateWarnings.length === 1 ? "Saved with a warning" : "Saved with warnings"}
            action={
              <button type="button" className="text-link" onClick={() => setCreateWarnings(null)}>
                Dismiss
              </button>
            }
          >
            {activeCreateWarnings.map((w) => (
              <p key={w}>{escapeControl(w)}</p>
            ))}
          </Note>
        )}

        <Section title="Routing">
          <FactList
            rows={[
              { label: "DNS zone", value: <code>{escapeControl(zone.zone || "—")}</code> },
              { label: "ID", value: <code>{escapeControl(id)}</code> },
              { label: "Upstream group", value: groupValue },
              { label: "While the group is down", value: termLabel(ZONE_FALLBACK, fallback) },
            ]}
          />
          <p>{ZONE_FALLBACK[fallback]?.help}</p>
          <Note>
            <p>
              Names in a forward zone are not filtered: they bypass block and allow bundles, lookup providers, and
              response checks for profiles that list this zone.
            </p>
          </Note>
        </Section>

        <LiveReferences
          kind="forward_zone"
          id={id}
          go={go}
          emptyUsedBy="No profile lists this forward zone, so it routes nothing yet."
        />

        <LiveDeleteSection
          noun="forward zone"
          name={zone.zone || id}
          references={refsQuery.data}
          referencesPending={refsQuery.isPending}
          referencesError={refsQuery.isError}
          onRetryReferences={() => void refsQuery.refetch()}
          onDelete={handleDelete}
        />
      </>
    );

    return (
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          { label: "Overview", content: overview },
          {
            label: "Settings",
            content: (
              <ForwardZoneForm
                key={id}
                existing={zone}
                onSaved={() => setCreateWarnings(null)}
                onCancel={dismiss}
              />
            ),
          },
        ]}
      />
    );
  }

  return (
    <>
      <div className="panel-head">
        <strong>{escapeControl(zone?.zone || zoneId)}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <div className="tab-body">{renderBody()}</div>
      </div>
    </>
  );
}
