import { useMemo, useState, type ReactNode } from "react";
import { Plus, Route } from "lucide-react";
import { StaleEntity, errorMessage } from "@/api/errors";
import { useReferences } from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import type { ForwardZoneDef, ProfileDef, UpstreamGroupDef } from "@/api/types";
import { zoneUsers } from "@/features/network/references";
import { idFromName, isSlug } from "@/lib/ids";
import { merge3 } from "@/lib/merge";
import { ZONE_FALLBACK, label as termLabel, options as termOptions } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  Choice,
  Identity,
  InlineEdit,
  Note,
  Panels,
  Section,
  editMark,
  type Dependency,
} from "../../console/primitives";
import { CREATE_ID, countLabel, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { InspectorShell } from "./inspector-shell";
import { copyableList, CopyPanel, DuplicateSection, freeId, useCopySeed } from "./duplicate";
import { Field } from "./field";
import { ListPage, ListRow } from "./list-page";
import { sortedList, type ListRoute } from "./sorting";
import { Loading, loadingPanels } from "./loading";
import { classifyLiveDnsGroups } from "./dns-groups";
import { omitKey } from "./helpers";
import { NestedCreateDialog } from "./nested-create";
import { useLiveSession } from "./provider";
import { PageReadNote, ReadErrorNote } from "./read-note";
import {
  EntityConflictBanner,
  InspectorErrorState,
  LiveDeleteSection,
  LiveReferences,
  liveCountText,
  useEntityConflictReload,
  type ReloadEntity,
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
): ReactNode {
  if (profiles !== undefined) {
    const count = zoneUsers(zoneId, profiles).length;
    return count === 0 ? "Unused" : countLabel(count, "profile");
  }
  if (isError) return "—";
  return isPending ? <Loading layout="text">Loading profiles…</Loading> : "Unused";
}

export function LiveForwardZonesPage({
  selectedId,
  rowLink,
  go,
  ...route
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  go: Go;
} & ListRoute>) {
  const zonesQuery = useEntities("forward-zones");
  const groupsQuery = useEntities("upstream-groups");
  const profilesQuery = useEntities("profiles");

  const zones = zonesQuery.data ?? [];
  const groupNameById = useMemo(
    () => new Map((groupsQuery.data ?? []).map((g) => [g.id ?? "", g.name || g.id || ""])),
    [groupsQuery.data],
  );

  const list = sortedList(
    zones,
    [
      { column: "zone", name: "Zone", value: (z) => z.zone || z.id },
      { column: "group", name: "Upstream group", value: (z) => z.group && (groupNameById.get(z.group) ?? z.group) },
      { column: "fallback", name: "Fallback", className: "col-secondary", value: (z) => termLabel(ZONE_FALLBACK, zoneFallbackOf(z)) },
      { column: "profiles", name: "Profiles", className: "col-secondary", value: (z) => profilesQuery.data && zoneUsers(z.id ?? "", profilesQuery.data).length, desc: true },
    ],
    route,
  );

  return (
    <ListPage
      label="Forward zones"
      actions={
        <a className="action secondary" {...go.link("zones", CREATE_ID)}>
          <Plus size={15} />
          New forward zone
        </a>
      }
      notes={<PageReadNote query={zonesQuery} severity="critical" title="Could not load forward zones" />}
      columns={list.columns}
      query={zonesQuery}
      loading="Loading forward zones…"
      empty={zones.length === 0 && "No forward zones configured."}
      count={liveCountText(zones.length, "forward zone", "forward zones")}
    >
      {list.rows.map((z) => {
        const id = z.id ?? "";
        const groupId = z.group ?? "";
        const groupLabel = groupId ? escapeControl(groupNameById.get(groupId) ?? groupId) : "—";
        const fallback = zoneFallbackOf(z);
        return (
          <ListRow
            key={id}
            selected={selectedId === id}
            link={rowLink(id)}
            icon={Route}
            name={escapeControl(z.zone || id)}
          >
            <td className="related-name" title={groupLabel}>{groupLabel}</td>
            <td className="col-secondary">{termLabel(ZONE_FALLBACK, fallback)}</td>
            <td className="col-secondary">
              {formatZoneProfileCount(id, profilesQuery.data, profilesQuery.isPending, profilesQuery.isError)}
            </td>
          </ListRow>
        );
      })}
    </ListPage>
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
  copy,
  duplicateProblem,
  onDuplicate,
  onReload,
  onSaved,
  onCancel,
}: Readonly<{
  existing?: ForwardZoneDef;
  /** The zone that a new one starts as a copy of, and all zones. */
  copy?: { source: ForwardZoneDef; zones: readonly ForwardZoneDef[] };
  duplicateProblem?: string;
  onDuplicate?: () => void;
  onReload?: ReloadEntity;
  onSaved?: (id: string) => void;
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
  const [staleEntity, setStaleEntity] = useState<StaleEntity<ForwardZoneDef> | null>(null);
  const conflictReload = useEntityConflictReload(onReload, () => resetForm(), staleEntity);
  const [groupCreateReq, setGroupCreateReq] = useState<Dependency | null>(null);

  // A copy is for another domain, so that is left to enter.
  const savedDraft = draftFromZone(copy ? { ...copy.source, id: "", zone: "" } : existing);
  const draft = edits ?? savedDraft;
  const baseZone = editBase ?? existing;
  const baseDraft = draftFromZone(baseZone);

  const { id, zone, group, fallback } = draft;
  const hasNewInput = Boolean(zone || id) || group !== savedDraft.group || fallback !== savedDraft.fallback;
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
      await saveZone.mutateAsync({
        id: existing?.id,
        body,
        base: baseZone,
        over: overwrite ? (current) => merge3(baseZone ?? current, body, current) : undefined,
      });
      setEdits(null);
      setEditBase(undefined);
      setFieldErrors({});
      if (copy) notify("Forward zone duplicated");
      else notify(isNew ? "Forward zone created" : "Forward zone saved");
      onSaved?.(trimmedId);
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

  function resetForm() {
    setEdits(null);
    setEditBase(undefined);
    setFieldErrors({});
    setSaveError("");
    setStaleEntity(null);
    setGroupCreateReq(null);
  }

  return (
    <>
      <InlineEdit
        dirty={dirty}
        unsaved={isNew ? hasNewInput : dirty}
        error={saveError}
        submit={isNew ? "Create forward zone" : "Apply Changes"}
        cancel={isNew ? onCancel : resetForm}
        saving={saveZone.isPending || conflictReload.reloading}
        apply={() => applySave(false)}
        footerNote={
          staleEntity && (
            <EntityConflictBanner
              title="Forward zone changed elsewhere"
              message={staleEntity.message}
              busy={saveZone.isPending}
              reloading={conflictReload.reloading}
              reloadError={conflictReload.reloadError}
              onReload={conflictReload.reload}
              onOverwrite={() => void applySave(true).catch((err: unknown) => setSaveError(errorMessage(err)))}
            />
          )
        }
      >
        <Section title="Forward zone settings">
          <Field
            label="DNS zone"
            help="Lowercase DNS zone, such as home.arpa, localdomain, or 2.0.192.in-addr.arpa. Matches the zone and all subdomains; trailing dots are stripped."
            error={fieldErrors.zone}
          >
            <input
              aria-label="DNS zone"
              spellCheck={false}
              autoComplete="off"
              placeholder="home.arpa"
              value={zone}
              {...editMark(!isNew && zone !== baseDraft.zone)}
              onChange={(e) => {
                const next = e.target.value;
                patchDraft(isNew && !idEdited ? { zone: next, id: freeId(idFromName(next), copy?.zones ?? []) } : { zone: next });
              }}
            />
          </Field>

          {isNew && (
            <Field
              label="ID"
              help="Unique identifier for this forward zone (lowercase letters, digits, hyphens, or underscores)."
              error={fieldErrors.id}
            >
              <input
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
            </Field>
          )}

          <Field
            label="Upstream group"
            help="The upstream group that answers queries for this zone. Both plain DNS and encrypted groups are accepted."
            error={fieldErrors.group}
          >
            {groupsQuery.isError && (
              <ReadErrorNote
                title="Could not load upstream groups"
                error={groupsQuery.error}
                onRetry={() => void groupsQuery.refetch()}
              />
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
          </Field>

          <Field
            label="While the group is down"
            help="Choose whether queries fail with SERVFAIL or fall back to the profile's upstream group when every upstream in this zone's group is unreachable."
          >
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
          </Field>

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
                {copy && <>Profiles that use {escapeControl(copy.source.zone || copy.source.id || "")} keep the original. </>}
                A new forward zone routes nothing until at least one profile selects it in Profile settings. Names in a
                forward zone bypass bundles, lookup providers, and response checks.
              </p>
            </Note>
          )}
        </Section>
        {onDuplicate && <DuplicateSection noun="forward zone" dirty={dirty} problem={duplicateProblem} onDuplicate={onDuplicate} />}
      </InlineEdit>

      <NestedCreateDialog request={groupCreateReq} onClose={() => setGroupCreateReq(null)} />
    </>
  );
}

export function LiveForwardZoneInspector({
  zoneId,
  tab: routeTab,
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
  // Until a copy can start, its settings say what is missing.
  const tab = routeTab === "Duplicate" ? "Settings" : routeTab;
  const { notify } = useLiveSession();
  const isCreate = zoneId === CREATE_ID;
  const zonesQuery = useEntities("forward-zones");
  const groupsQuery = useEntities("upstream-groups");
  const refsQuery = useReferences("forward_zone", zoneId, !isCreate);
  const deleteZone = useDeleteEntity("forward-zones");
  const zone = zonesQuery.data?.find((z) => z.id === zoneId);
  const { data: readable, problem: duplicateProblem } = copyableList(zonesQuery);
  const copy = useCopySeed(routeTab === "Duplicate", zone && readable ? () => zone : undefined);
  if (isCreate) {
    return (
      <InspectorShell title="New forward zone" dismiss={dismiss}>
        <div className="tab-body">
          <ForwardZoneForm
            onSaved={(id) => go("zones", id)}
            onCancel={dismiss}
          />
        </div>
      </InspectorShell>
    );
  }

  if (copy) {
    return (
      <CopyPanel title="Duplicate forward zone" onClose={() => setTab("Settings")}>
        {(close) => (
          <ForwardZoneForm
            copy={{ source: copy, zones: zonesQuery.data ?? [] }}
            onSaved={(id) => go("zones", id)}
            onCancel={close}
          />
        )}
      </CopyPanel>
    );
  }

  const groups = groupsQuery.data;

  async function handleDelete() {
    await deleteZone.mutateAsync(zoneId);
    notify("Forward zone deleted");
    go.list();
  }

  function renderBody() {
    if (zonesQuery.isPending && !zone) return <Panels tab={tab} setTab={setTab} items={loadingPanels(["Overview", "Settings"], tab, "Loading forward zone…")} />;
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

        <Section title="Filtering">
          <p>
            Names in a forward zone are not filtered: they bypass block and allow bundles, lookup providers, and
            response checks for profiles that list this zone.
          </p>
        </Section>

        <LiveReferences
          kind="forward_zone"
          id={id}
          go={go}
          emptyUsedBy="No profile lists this forward zone, so it routes nothing yet."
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
              <>
                <ForwardZoneForm
                  key={id}
                  existing={zone}
                  onReload={() => zonesQuery.refetch()}
                  duplicateProblem={duplicateProblem}
                  onDuplicate={() => setTab("Duplicate")}
                  onCancel={dismiss}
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
            ),
          },
        ]}
      />
    );
  }

  return (
    <InspectorShell title={escapeControl(zone?.zone || zoneId)} dismiss={dismiss}>
      {renderBody()}
    </InspectorShell>
  );
}
