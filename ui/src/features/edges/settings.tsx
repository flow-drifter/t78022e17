import * as React from "react";
import { Link } from "@tanstack/react-router";
import { Trash2Icon } from "lucide-react";
import type { usePageDraftGuard } from "@/components/patterns/drafts";
import { Field } from "@/components/patterns/field";
import { FormSection, type SectionNote } from "@/components/patterns/form";
import { FormShell, useFormState, type FormApi } from "@/components/patterns/form-shell";
import { ConfirmImpact, ImpactNote, type Consumer } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { overrideChanges, type Overridden } from "@/components/patterns/overrides";
import { SettingField, type Provenance } from "@/components/patterns/setting-field";
import { Mono } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { client, unwrap } from "@/api/http";
import { useEdgeUnifi, qk, saveEdgeComposed, useEdgeMutation, useEntities } from "@/api/queries";
import { StaleEntity } from "@/api/errors";
import type { Composed } from "@/api/queries/entities";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { deepEqual } from "@/lib/merge";
import { at, mergeIntents, overlapsOf, sameJson } from "@/features/lists/inherit";
import { InheritsPanel } from "@/features/lists/live";
import { usableIntent } from "@/features/profiles/data";
import type { EdgeDef, EdgeView, ListenerDef, ResolvedView } from "@/api/types";
import { QueryView } from "@/components/patterns/states";
import { useQuery } from "@tanstack/react-query";
import { schemaDefault } from "@/lib/provenance";
import { endFollow, followEffects, type Follow } from "@/features/rollout/follow";
import { followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { UnitInput, rangeText, wholeNumber } from "@/features/network/unit-input";
import { KEY_RE, verdictTotal } from "./facts";
import { edgeFollowKey } from "./search";

/** A number setting: its range as core checks it, and its unit. Keyed by core's field path. */
const NUMBERS = {
  bundle_budget_mib: { min: 16, max: 65_536, unit: "MiB" },
  overlay_budget_mib: { min: 1, max: 4096, unit: "MiB" },
  verdict_budget_mib: { min: 1, max: 4096, unit: "MiB" },
  "firewall.ack_wait_ms": { min: 0, max: 2000, unit: "ms" },
  "cache.size_mib": { min: 1, max: 1024, unit: "MiB" },
  "cache.stale_ttl_s": { min: 1, max: 3600, unit: "seconds" },
  "cache.stale_max_s": { min: 0, max: 604_800, unit: "seconds" },
  "cache.prefetch_min_hits": { min: 1, max: 1_000_000, unit: "uses" },
  "logging.spool_after_s": { min: 1, max: 3600, unit: "seconds" },
  "logging.spool_max_mib": { min: 1, max: 1_048_576, unit: "MiB" },
  "logging.batch_max": { min: 1, max: 1000, unit: "records" },
  "limits.client_qps": { min: 1, max: 100_000, unit: "queries a second" },
  "limits.client_inflight": { min: 1, max: 4096, unit: "queries" },
  "limits.max_rrset_records": { min: 0, max: 1024, unit: "records" },
} as const;
type NumberField = keyof typeof NUMBERS;
const NUMBER_FIELDS = Object.keys(NUMBERS) as NumberField[];

/** The form's values: numbers as typed, keyed by the path core names a problem by. */
type EdgeValues = Record<NumberField, string> & {
  name: string;
  key: string;
  auto_update: boolean;
  "logging.query_waterfall": boolean;
  networks: NonNullable<EdgeDef["unifi"]>["networks"];
  /** Empty: no limit beyond the SSD's free space. */
  "logging.ssd_spool_max_mib": string;
  /** The settings this edge sets here (#71, core's `config::edge_live`), by path, sorted; the others it inherits. */
  $overrides: string[];
};

/** The settings an edge inherits (#71) from the release's defaults. */
export const INHERITED_FIELDS = [...NUMBER_FIELDS, "auto_update", "logging.query_waterfall", "logging.ssd_spool_max_mib"] as const;
type InheritedField = (typeof INHERITED_FIELDS)[number];
const isInherited = (k: string): k is InheritedField => (INHERITED_FIELDS as readonly string[]).includes(k);

/** The paths a stored intent (core's `stored`) sets, among the settings the form shows. */
export function edgeOverridesOf(stored: unknown): string[] {
  return INHERITED_FIELDS.filter((f) => {
    let cur: unknown = stored;
    for (const k of f.split(".")) cur = cur !== null && typeof cur === "object" && !Array.isArray(cur) ? (cur as Record<string, unknown>)[k] : undefined;
    return cur !== undefined;
  }).sort((a, b) => a.localeCompare(b));
}

/** What the edge inherits at a path (core's `inherited`). */
function inheritedAt(view: Pick<ResolvedView, "inherited"> | undefined, path: InheritedField): unknown {
  let cur: unknown = view?.inherited;
  for (const k of path.split(".")) cur = cur !== null && typeof cur === "object" ? (cur as Record<string, unknown>)[k] : undefined;
  return cur === undefined ? schemaDefault("EdgeDef", path) : cur;
}

/** The text a field shows for an inherited value. */
function inheritedText(view: Pick<ResolvedView, "inherited"> | undefined, path: InheritedField): string | boolean {
  const x = inheritedAt(view, path);
  if (path === "auto_update" || path === "logging.query_waterfall") return x === true;
  return typeof x === "number" ? String(x) : "";
}

const LABELS: Record<string, string> = {
  name: "Name",
  key: "Key fingerprint",
  auto_update: "Software updates",
  bundle_budget_mib: "Memory for bundles",
  overlay_budget_mib: "Memory for recent changes",
  verdict_budget_mib: "Memory planned for lookup verdicts",
  "firewall.ack_wait_ms": "Wait for the firewall before answering",
  cache: "Answer cache",
  "cache.size_mib": "Answer cache size",
  "cache.stale_ttl_s": "Lifetime of an expired answer given to a device",
  "cache.stale_max_s": "Keep expired answers for",
  "cache.prefetch_min_hits": "Refresh ahead after",
  logging: "Query log delivery",
  "logging.query_waterfall": "Request waterfalls",
  "logging.spool_after_s": "Write to disk after",
  "logging.spool_max_mib": "Disk space for waiting log records",
  "logging.ssd_spool_max_mib": "SSD space for waiting log records",
  "logging.batch_max": "Records sent at once",
  limits: "Limits per device",
  "limits.client_qps": "Queries a second per device",
  "limits.client_inflight": "Queries in progress per device",
  "limits.max_rrset_records": "Records in one answer set",
};

const num = (path: NumberField, v: unknown): string => {
  if (typeof v === "number") return String(v);
  const d = schemaDefault("EdgeDef", path);
  return typeof d === "number" || typeof d === "string" ? String(d) : "";
};

function valuesOf(e: EdgeView, overrides: readonly string[] = []): EdgeValues {
  return {
    $overrides: [...overrides].sort((a, b) => a.localeCompare(b)),
    name: e.name ?? "",
    key: e.key ?? "",
    auto_update: e.auto_update ?? true,
    "logging.query_waterfall": e.logging?.query_waterfall ?? false,
    bundle_budget_mib: num("bundle_budget_mib", e.bundle_budget_mib),
    overlay_budget_mib: num("overlay_budget_mib", e.overlay_budget_mib),
    verdict_budget_mib: num("verdict_budget_mib", e.verdict_budget_mib),
    "firewall.ack_wait_ms": num("firewall.ack_wait_ms", e.firewall?.ack_wait_ms),
    networks: e.unifi?.networks,
    "cache.size_mib": num("cache.size_mib", e.cache?.size_mib),
    "cache.stale_ttl_s": num("cache.stale_ttl_s", e.cache?.stale_ttl_s),
    "cache.stale_max_s": num("cache.stale_max_s", e.cache?.stale_max_s),
    "cache.prefetch_min_hits": num("cache.prefetch_min_hits", e.cache?.prefetch_min_hits),
    "logging.spool_after_s": num("logging.spool_after_s", e.logging?.spool_after_s),
    "logging.spool_max_mib": num("logging.spool_max_mib", e.logging?.spool_max_mib),
    "logging.ssd_spool_max_mib": typeof e.logging?.ssd_spool_max_mib === "number" ? String(e.logging.ssd_spool_max_mib) : "",
    "logging.batch_max": num("logging.batch_max", e.logging?.batch_max),
    "limits.client_qps": num("limits.client_qps", e.limits?.client_qps),
    "limits.client_inflight": num("limits.client_inflight", e.limits?.client_inflight),
    "limits.max_rrset_records": num("limits.max_rrset_records", e.limits?.max_rrset_records),
  };
}

/** The form's own checks, by core's field paths (config/validate.rs `edge_rules`). */
export function validateEdge(v: EdgeValues): Record<string, string> {
  const out: Record<string, string> = {};
  if (v.name.trim() === "") out.name = "Give the edge a name.";
  if (!KEY_RE.test(v.key.trim())) out.key = "Not a key fingerprint: SHA256: followed by 43 letters, digits, + or /.";
  for (const f of NUMBER_FIELDS) {
    const r = NUMBERS[f];
    if (wholeNumber(v[f], r.min, r.max) === null) out[f] = rangeText(r.min, r.max, r.unit);
  }
  if (v["logging.ssd_spool_max_mib"].trim() !== "" && wholeNumber(v["logging.ssd_spool_max_mib"], 1, 1_048_576) === null) out["logging.ssd_spool_max_mib"] = `${rangeText(1, 1_048_576, "MiB")} Leave it empty for no limit.`;
  return out;
}

/**
 * What a save sends (#71): the edge's intent. Its identity and host fields (its UniFi network
 * policies), and the settings it sets here only, so what it leaves out keeps
 * following the release's defaults, and saving an unrelated edit never turns an inherited value
 * into an override.
 */
function bodyOf(v: EdgeValues): EdgeDef {
  const body: Record<string, unknown> = {
    name: v.name.trim(),
    key: v.key.trim(),
    unifi: {
      ...(v.networks?.length ? { networks: v.networks } : {}),
    },
  };
  for (const f of v.$overrides.filter(isInherited)) {
    const [top, sub] = f.split(".") as [string, string | undefined];
    if (sub === undefined) body[top] = overrideValue(v, f);
    else body[top] = { ...(body[top] as Record<string, unknown> | undefined), [sub]: overrideValue(v, f) };
  }
  return body;
}

/** The value a save sends for a setting set here. */
function overrideValue(v: EdgeValues, f: InheritedField): unknown {
  if (f === "auto_update" || f === "logging.query_waterfall") return v[f];
  if (f === "logging.ssd_spool_max_mib") return v[f].trim() === "" ? null : wholeNumber(v[f], 1, 1_048_576);
  return wholeNumber(v[f], NUMBERS[f].min, NUMBERS[f].max) ?? 0;
}

const withUnit = (n: number, unit: string) => `${n.toLocaleString("en-US")} ${unit}`;

/** An edge setting's value as the form holds it, in words. */
function settingWords(f: InheritedField, x: string | boolean): string {
  if (f === "auto_update" || f === "logging.query_waterfall") return x === true ? "On" : "Off";
  // The SSD spool without a number has no limit of its own.
  if (f === "logging.ssd_spool_max_mib") return x === "" ? "no limit beyond the SSD's free space" : withUnit(Number(x), "MiB");
  return withUnit(Number(x) || 0, NUMBERS[f].unit);
}

/** What the edge would inherit, in words. */
const inheritedWords = (view: Pick<ResolvedView, "inherited"> | undefined, f: InheritedField) => settingWords(f, inheritedText(view, f));

/**
 * Where an edge setting's value comes from (#71): an override when the edge's intent sets it (core's
 * `stored`, kept in `$overrides`), even when that equals what it inherits, with what Inherit brings
 * back; otherwise Default. The log
 * retention is managed from Settings and has no provenance here.
 */
export function edgeProvenance(path: InheritedField, v: Pick<EdgeValues, "$overrides">, view: Pick<ResolvedView, "inherited"> | undefined): Provenance | undefined {
  return v.$overrides.includes(path) ? { source: "override", inherited: inheritedWords(view, path) } : { source: "default" };
}

/**
 * The draft's ancestor and its body without `unifi` where the stored intent it was edited from
 * has none and the draft left it as it was: an absent `unifi` is then not a change elsewhere.
 */
export function withoutUnchangedUnifi(ancestor: EdgeDef, mine: EdgeDef, stored: unknown): [EdgeDef, EdgeDef] {
  const hasUnifi = stored !== null && typeof stored === "object" && Object.hasOwn(stored, "unifi");
  if (hasUnifi || JSON.stringify(ancestor.unifi) !== JSON.stringify(mine.unifi)) return [ancestor, mine];
  const { unifi: _a, ...a } = ancestor;
  const { unifi: _m, ...m } = mine;
  return [a, m];
}

/** An edge's intent as "Save mine over it" merges it (features/lists/inherit.ts `mergeIntents`). */
export const EDGE_LAYERS = {
  managed: ["id", "name", "key", "created_at", "unifi"],
  sent: ["name", "key", "unifi"],
  presetGives: () => false,
} as const;

/** What an edge's draft is edited from (#71): the edge and core's view of it, read together. */
interface Snapshot {
  edge: EdgeView;
  view: ResolvedView;
}

/** Both sides changed these paths: the reader is asked before mine replaces theirs (#71). */
class NeedsConfirmation extends Error {
  constructor(
    readonly lines: string[],
    /** Each path with what both sides held there when asked. */
    readonly signature: [string, string][],
  ) {
    super("Saving yours replaces a change made elsewhere.");
  }
}

/** The reader chose not to save over a change made elsewhere: nothing was written. */
class KeptOpen extends Error {
  constructor() {
    super("Nothing was saved. Your changes are still in the form, and what was changed elsewhere is still in place.");
  }
}

/** Live defaults for the edge form (#71): what Inherit brings back, and marking a change as an override. */
interface EdgeLive {
  view: ResolvedView | undefined;
  reset: (path: InheritedField) => void;
}

function NumberSetting({ form, name, help, live }: Readonly<{ form: FormApi<EdgeValues>; name: NumberField; help: React.ReactNode; live: EdgeLive }>) {
  return (
    <SettingField label={LABELS[name] ?? name} help={help} provenance={edgeProvenance(name, form.values, live.view)} onReset={() => live.reset(name)} {...form.field(name)}>
      {(control) => <UnitInput {...control} value={form.values[name]} onChange={(x) => form.set(name, x)} unit={NUMBERS[name].unit} />}
    </SettingField>
  );
}

/** A problem core names for a group of settings as a whole (`cache`, `logging`, `limits`). */
function GroupError({ form, name }: { form: FormApi<EdgeValues>; name: string }) {
  const error = form.errors[name];
  if (!error) return null;
  return (
    <p role="alert" id={form.field(name).id} tabIndex={-1} className="text-small text-critical-foreground">
      {error}
    </p>
  );
}

/** A setting a closed section can name. */
type NoteField = NumberField | "logging.ssd_spool_max_mib" | "logging.query_waterfall";

/**
 * The settings of a section set here (#71), for its collapsed summary ("Overridden: …"): each with
 * its value, and said to be the same as what it would inherit where it is, so a value pinned at
 * its default reads apart from one changed.
 */
function changed(v: EdgeValues, fields: NoteField[], view: Pick<ResolvedView, "inherited"> | undefined): SectionNote[] {
  return fields.filter((f) => v.$overrides.includes(f)).map((f) => {
    const now = settingWords(f, v[f]);
    return { label: LABELS[f] ?? f, value: now === inheritedWords(view, f) ? `${now}, the same as it would inherit` : now };
  });
}

const errorsIn = (form: FormApi<EdgeValues>, prefix: string) => Object.keys(form.errors).filter((k) => k === prefix || k.startsWith(`${prefix}.`)).length;

/** The settings an edge's values set here, with their values. */
const overrideMap = (v: EdgeValues) => new Map(INHERITED_FIELDS.filter((f) => v.$overrides.includes(f)).map((f) => [f, v[f]] as const));

function edgeImpact(v: EdgeValues, edge: EdgeView) {
  return [
    v.key.trim() !== (edge.key ?? "") && "The machine that holds the old key can no longer connect as this edge; the one that holds the new key can.",
    "The edge gets the change with its next configuration; an offline edge follows when it reconnects. This page then shows whether it applied it.",
  ];
}

/**
 * An edge's settings: who it is, its firewall wait, and its budgets and limits. Saving is
 * followed to the edge with the shared rollout chain; deleting says which listeners lose this edge.
 */
export function EdgeSettings(props: Readonly<{ edge: EdgeView; guard: ReturnType<typeof usePageDraftGuard>; onDeleted: () => void }>) {
  const resolved = useEdgeResolved(props.edge.id ?? "");
  return (
    <>
      <QueryView query={resolved} what="Where the edge's settings come from" rows={8}>
        {(view) => <EdgeSettingsForm {...props} view={view} />}
      </QueryView>
      {/* Without core's view (its intent can't be read: 409), editing waits, but deleting the edge
          needs only the edge itself. */}
      {resolved.data === undefined && resolved.error ? <DeleteEdgeOnly edge={props.edge} guard={props.guard} onDeleted={props.onDeleted} /> : null}
    </>
  );
}

/** Delete edge, alone: while the settings can't be edited, the edge can still be removed. */
function DeleteEdgeOnly({ edge, guard, onDeleted }: Readonly<{ edge: EdgeView; guard: ReturnType<typeof usePageDraftGuard>; onDeleted: () => void }>) {
  const id = edge.id ?? "";
  const listeners = useEntities("listeners");
  const remove = useEdgeMutation(() => unwrap(client.DELETE("/api/ui/v1/edges/{id}", { params: { path: { id } } })), { removes: true });
  const out = useOutcome();
  const [deleting, setDeleting] = React.useState(false);
  const assigned = consumersOf(id, listeners.data);
  return (
    <>
      <Button type="button" variant="outline" className="text-critical-foreground" onClick={() => setDeleting(true)} disabled={out.busy}>
        <Trash2Icon /> Delete edge
      </Button>
      <OutcomeNote outcome={out.outcome} onDismiss={out.clear} />
      <DeleteEdgeConfirm edge={edge} open={deleting} onOpenChange={setDeleting} listeners={listeners} assigned={assigned} onConfirm={() => {
        void out.run({ doing: "Deleting the edge…", done: "The edge was deleted", failed: "The edge was not deleted" }, () => remove.mutateAsync(undefined)).then((ok) => {
          if (ok === undefined) return;
          guard.allowNext();
          onDeleted();
        });
      }} />
    </>
  );
}

/** The listeners that lose an edge when it is deleted. */
function consumersOf(id: string, listeners: ListenerDef[] | undefined): Consumer[] {
  return (listeners ?? [])
    .filter((l) => (l.edges ?? []).includes(id))
    .map((l) => ({
      kind: "Listener",
      label: l.name || l.id || "",
      to: "/listeners/$listenerId" as const,
      params: { listenerId: l.id ?? "" },
      effect: (l.edges ?? []).length === 1 ? "no edge runs it afterwards" : "stays on its other edges",
    }));
}

/** What deleting an edge does, asked before it is done. */
function DeleteEdgeConfirm({ edge, open, onOpenChange, listeners, assigned, onConfirm }: Readonly<{ edge: EdgeView; open: boolean; onOpenChange: (o: boolean) => void; listeners: { data?: unknown; error: unknown }; assigned: Consumer[]; onConfirm: () => void }>) {
  return (
    <ConfirmImpact
      open={open}
      onOpenChange={onOpenChange}
      title={`Delete the edge ${edge.name || (edge.id ?? "")}?`}
      effect="Core forgets its key, so the machine can no longer connect or receive changes. Core removes it from every assigned listener. The running edge refuses DNS once its assignment expires. Check Networks for outstanding redirect cleanup before stopping the edge."
      consumers={listeners.data ? { state: "known", items: assigned } : listeners.error ? { state: "unknown", why: "the listeners could not be read" } : { state: "loading" }}
      none="No listener runs on this edge."
      confirmLabel="Delete edge"
      destructive
      onConfirm={onConfirm}
    />
  );
}

/** The key of an edge's resolved view (#71): under the edges' key, so a save that reads the edges again reads it too. */
export const edgeResolvedKey = (id: string) => [...qk.edges, id, "resolved"] as const;

/** `GET edges/{id}/resolved`: the edge's intent, what it inherits from the defaults, and where each setting comes from. */
export function useEdgeResolved(id: string) {
  return useQuery({
    queryKey: edgeResolvedKey(id),
    queryFn: async ({ signal }) => usableIntent(await unwrap(client.GET("/api/ui/v1/edges/{id}/resolved", { params: { path: { id } }, signal }))),
    enabled: id !== "",
  });
}

function EdgeSettingsForm({ edge, view, guard, onDeleted }: Readonly<{ edge: EdgeView; view: ResolvedView; guard: ReturnType<typeof usePageDraftGuard>; onDeleted: () => void }>) {
  const id = edge.id ?? "";
  const listeners = useEntities("listeners");
  const profiles = useEntities("profiles");
  const providers = useEntities("lookup-providers");
  const statuses = useEdgeStatuses();
  // The edges' statuses as last read: a save that waited for a question starts its rollout from
  // these, not from the ones read when it was asked (#71).
  const latestStatuses = React.useRef(statuses);
  React.useEffect(() => {
    latestStatuses.current = statuses;
  });
  const save = useEdgeMutation(({ compose }: { compose: () => Promise<Composed<EdgeDef>> }) => saveEdgeComposed(id, compose));
  const [asking, setAsking] = React.useState<{ lines: string[]; answer: (ok: boolean) => void } | null>(null);
  // The form starts from core's view alone: the settings the edge runs with and what it sets here,
  // read together (#71); the list's read adds only its status and listeners.
  const current = React.useMemo<EdgeView>(() => ({ ...edge, ...(view.effective as EdgeDef) }), [edge, view]);
  const snapshot = React.useMemo<Snapshot>(() => ({ edge: current, view }), [current, view]);
  // The question a "Save mine over it" waits on; leaving the page answers no.
  const pendingAnswer = React.useRef<((ok: boolean) => void) | null>(null);
  React.useEffect(
    () => () => {
      pendingAnswer.current?.(false);
    },
    [],
  );
  const ask = (lines: string[]) =>
    new Promise<boolean>((resolve) => {
      const answer = (ok: boolean) => {
        pendingAnswer.current = null;
        setAsking(null);
        resolve(ok);
      };
      pendingAnswer.current = answer;
      setAsking({ lines, answer });
    });
  const remove = useEdgeMutation(() => unwrap(client.DELETE("/api/ui/v1/edges/{id}", { params: { path: { id } } })), { removes: true });
  const out = useOutcome();
  const [deleting, setDeleting] = React.useState(false);
  const start = React.useMemo(() => valuesOf(current, edgeOverridesOf(view.stored)), [current, view]);
  const raw = useFormState<EdgeValues, Snapshot>({
    initial: start,
    // What the draft was started from: the edge and core's view of it. A save reads core's view
    // again in the edge's turn of the write queue and checks its intent and settings are still
    // those (its status and listeners change by themselves and are not compared), so a change made
    // elsewhere, one that only sets a value equal to its default included, is asked about instead
    // of written over.
    source: snapshot,
    validate: validateEdge,
    save: async (v, { overwrite, base }) => {
      const key = edgeFollowKey(id);
      const from = base;
      const mine = bodyOf(v);
      // Paths both sides changed that the reader confirmed, each with what both sides held then.
      const confirmed = new Map<string, string>();
      // Each write, a retried one included (core refused one on an older read), starts the
      // rollout from the edges' statuses as they are then: a configuration published before it
      // is not taken for this one.
      let follow: Follow | undefined;
      const sending = (c: Composed<EdgeDef>): Composed<EdgeDef> => {
        follow = followConfigChange(key, "Edge settings saved", latestStatuses.current);
        return c;
      };
      const compose = async (): Promise<Composed<EdgeDef>> => {
        const now = usableIntent(await unwrap(client.GET("/api/ui/v1/edges/{id}/resolved", { params: { path: { id } } })));
        const moved = !sameJson(now.stored, from.view.stored) || !deepEqual(now.effective, from.view.effective);
        // The write is conditional on this read (`revision`): nothing written after it is lost.
        if (!moved) return sending({ body: mine, revision: now.revision });
        if (!overwrite) throw new StaleEntity(now.effective);
        // "Save mine over it", path by path: what this draft did not change is taken as core has
        // it now (a value set or reset elsewhere stays so); where both changed a setting, it is
        // said first, and asked again if either side's value there moved since. An edge stored
        // without `unifi` keeps it out of the comparison while the draft did not change it.
        const theirs = now.stored !== null && typeof now.stored === "object" && !Array.isArray(now.stored) ? (now.stored as Record<string, unknown>) : {};
        const [ancestor, mineBody] = withoutUnchangedUnifi(bodyOf(valuesOf(from.edge, edgeOverridesOf(from.view.stored))), mine, from.view.stored);
        const overlap = overlapsOf(ancestor, mineBody, theirs, EDGE_LAYERS);
        const signature = overlap.map((p): [string, string] => [p, JSON.stringify({ theirs: at(theirs, p), mine: at(mineBody, p) })]);
        if (signature.some(([p, sig]) => confirmed.get(p) !== sig)) {
          throw new NeedsConfirmation(overlap.map((p) => `${Object.hasOwn(LABELS, p) ? LABELS[p] : p}: yours replaces what was set elsewhere.`), signature);
        }
        return sending({ body: mergeIntents(ancestor, mineBody, theirs, EDGE_LAYERS), revision: now.revision });
      };
      const attempt = async (): Promise<void> => {
        try {
          const outcome = await save.mutateAsync({ compose });
          if (follow) followEffects(key, (outcome as { effects?: NonNullable<Follow["effects"]> }).effects, follow);
        } catch (e) {
          if (follow) endFollow(key, follow);
          if (!(e instanceof NeedsConfirmation)) throw e;
          // Nothing is written and the edge's write queue is free while the reader decides; a yes
          // reads the edge again and saves on what it holds then.
          if (!(await ask(e.lines))) throw new KeptOpen();
          for (const [p, sig] of e.signature) confirmed.set(p, sig);
          await attempt();
        }
      };
      await attempt();
    },
  });
  // A setting changed here is set here (#71), even to the value it inherits.
  const mark = (path: string, on: boolean) => {
    if (!isInherited(path)) return;
    raw.update((x) => {
      const rest = x.$overrides.filter((o) => o !== path);
      const next = on ? [...rest, path].sort((a, b) => a.localeCompare(b)) : rest;
      return next.length === x.$overrides.length ? x : { ...x, $overrides: next };
    });
  };
  const form: FormApi<EdgeValues> = {
    ...raw,
    set: (field, value) => {
      raw.set(field, value);
      mark(field, true);
    },
  };
  const live: EdgeLive = {
    view,
    reset: (path) => {
      raw.set(path, inheritedText(view, path));
      mark(path, false);
    },
  };
  const v = form.values;
  // Its own UniFi controller is connected (its UniFi tab).
  const connected = !!useEdgeUnifi(id);
  const [clearPolicies, setClearPolicies] = React.useState(false);
  const total = verdictTotal(profiles.data, providers.data);
  const budget = wholeNumber(v.verdict_budget_mib, 1, 4096);
  const over = total !== null && budget !== null && total > budget;
  const assigned = consumersOf(id, listeners.data);
  const overridden: Overridden[] = INHERITED_FIELDS.filter((f) => v.$overrides.includes(f)).map((f) => ({
    key: f,
    label: LABELS[f] ?? f,
    now: settingWords(f, v[f]),
    provenance: { source: "override", inherited: inheritedWords(view, f) },
  }));
  const budgetNotes = changed(v, ["bundle_budget_mib", "overlay_budget_mib", "verdict_budget_mib"], live.view);
  const cacheNotes = changed(v, ["cache.size_mib", "cache.stale_ttl_s", "cache.stale_max_s", "cache.prefetch_min_hits"], live.view);
  const limitNotes = changed(v, ["limits.client_qps", "limits.client_inflight", "limits.max_rrset_records"], live.view);
  const logNotes = changed(v, ["logging.query_waterfall", "logging.spool_after_s", "logging.spool_max_mib", "logging.ssd_spool_max_mib", "logging.batch_max"], live.view);
  return (
    <>
      <FormShell
        form={form}
        label="Edge settings"
        labels={LABELS}
        saveLabel="Save settings"
        guard={guard}
        changes={overrideChanges(overrideMap(start), overrideMap(v))}
        actions={
          <Button type="button" variant="outline" className="text-critical-foreground" onClick={() => setDeleting(true)} disabled={out.busy}>
            <Trash2Icon /> Delete edge
          </Button>
        }
      >
        <InheritsPanel view={view} own="This edge" what="edge" items={overridden} onInherit={(keys) => keys.filter(isInherited).forEach(live.reset)} />
        <FormSection title="The edge">
          <Field label="Name" required help="How the edge is shown in lists, alerts and the query log's scope." {...form.field("name")}>
            {(control) => <Input {...control} value={v.name} onChange={(e) => form.set("name", e.target.value)} autoComplete="off" className="max-w-md" />}
          </Field>
          <p className="text-small">
            {connected ? "This edge reads its own UniFi controller." : "This edge refuses DNS until its UniFi controller is connected."}{" "}
            Set the controller on the edge’s{" "}
            <Link to="/edges/$edgeId" params={{ edgeId: id }} search={{ tab: "unifi" }} className="underline underline-offset-2">UniFi tab</Link>.
          </p>
          {!!v.networks?.length && <div>
            <Button type="button" variant="outline" onClick={() => setClearPolicies(true)}>Clear network policies</Button>
            <ConfirmImpact
              open={clearPolicies} onOpenChange={setClearPolicies}
              title="Clear all network policies for this edge?"
              effect="Saving rejects IPv6 DNS on redirected networks and turns destination access off. UniFi blocks remain in place."
              consumers={{ state: "known", items: v.networks.map((p) => ({ kind: "Network", label: p.network })) }}
              none="No network policies." confirmLabel="Clear network policies" destructive
              onConfirm={() => { form.set("networks", []); setClearPolicies(false); }}
            />
          </div>}
          <SettingField
            label="Software updates"
            help="Whether the edge installs a new Picket release by itself when core offers one. When off, the update waits for the Install button on this page."
            provenance={edgeProvenance("auto_update", v, live.view)}
            onReset={() => live.reset("auto_update")}
            {...form.field("auto_update")}
          >
            {(control) => (
              <span className="flex items-center gap-2 text-body">
                <Checkbox {...control} checked={v.auto_update} onCheckedChange={(c) => form.set("auto_update", c === true)} />
                <span aria-hidden>{v.auto_update ? "Installed automatically" : "Wait for me"}</span>
              </span>
            )}
          </SettingField>
        </FormSection>

        <FormSection
          title="Destination firewall"
          description="Enforce opens destinations from eligible DNS answers. Monitor counts misses without opening destinations. Switching to Monitor or Off leaves any UniFi block in place."
        >
          {connected && (
            <p className="text-small">
              Set DNS profiles, IPv6 DNS and destination access per network in{" "}
              <Link to="/networks" search={{ edge: id }} className="underline underline-offset-2">Networks</Link>.
              Verify removal of DNS redirects before stopping this edge.
            </p>
          )}
          <p className="text-small text-muted-foreground">
            Set permanent exceptions in UniFi. They do not bypass DNS interception or strict firewall confirmation.
            With strict confirmation enabled, an unconfirmed entry can cause SERVFAIL even if UniFi permits the connection.
          </p>
          <NumberSetting
            form={form}
            name="firewall.ack_wait_ms"
            live={live}
            help="How long an answer waits for the firewall to let its addresses through before it is sent anyway. Longer avoids a first connection that fails; shorter keeps answers fast when the firewall is slow."
          />
        </FormSection>

        <FormSection title="Memory" advanced inherits description="How much of the edge's memory Picket's data may take." notes={budgetNotes} errors={errorsIn(form, "bundle_budget_mib") + errorsIn(form, "overlay_budget_mib") + errorsIn(form, "verdict_budget_mib")} warning={over ? `Lookup providers checked before answering may take ${total} MiB, above the ${budget} MiB planned here.` : null}>
          <NumberSetting form={form} name="bundle_budget_mib" live={live} help="The most memory the edge uses for the bundles it holds in memory. A bundle version that would pass it is not applied on this edge: the edge keeps the version it had and reports the failure." />
          <NumberSetting form={form} name="overlay_budget_mib" live={live} help="The most memory for what changed in bundles and lookup verdicts since their last full version." />
          <NumberSetting
            form={form}
            name="verdict_budget_mib"
            live={live}
            help={
              <>
                The memory planned for cached verdicts of lookup providers that are checked before answering. It limits nothing by itself: Picket warns when those providers together are allowed more.{" "}
                {total === null ? "Their total is being read." : `They are allowed ${total} MiB in total now.`}
              </>
            }
          />
          {over && (
            <output className="text-small text-attention-foreground">
              The lookup providers checked before answering may take {total} MiB, above the {budget} MiB planned here. Raise this, or lower a provider&apos;s cache size.
            </output>
          )}
        </FormSection>

        <FormSection title="Answer cache" advanced inherits description="The answers the edge keeps to answer repeated queries without asking an upstream." notes={cacheNotes} errors={errorsIn(form, "cache")}>
          <GroupError form={form} name="cache" />
          <NumberSetting form={form} name="cache.size_mib" live={live} help="Memory for cached answers. When it is full the least used answers make room." />
          <NumberSetting form={form} name="cache.stale_max_s" live={live} help="How long an answer is kept after it expired, to be used when every upstream fails or when a group serves expired answers while refreshing." />
          <NumberSetting form={form} name="cache.stale_ttl_s" live={live} help="The lifetime a device is told for an expired answer, so it asks again soon." />
          <NumberSetting form={form} name="cache.prefetch_min_hits" live={live} help="An answer used at least this often shortly before it expires is refreshed in the background, so the next query does not wait." />
        </FormSection>

        <FormSection title="Limits per device" advanced inherits description="What one device may ask of the edge. A query over a limit is refused and not logged." notes={limitNotes} errors={errorsIn(form, "limits")}>
          <GroupError form={form} name="limits" />
          <NumberSetting form={form} name="limits.client_qps" live={live} help="Sustained queries a second from one device. Short bursts, as when a page loads, are let through." />
          <NumberSetting form={form} name="limits.client_inflight" live={live} help="Queries of one device that may be waiting for an answer at the same time." />
          <NumberSetting form={form} name="limits.max_rrset_records" live={live} help="The most records of one name and type the edge accepts from an upstream. A larger answer is refused and the device gets a failure. 0 means no limit of its own." />
        </FormSection>

        <FormSection title="Query log delivery" advanced inherits description="How the edge sends its query log to core, and how much it keeps while core cannot be reached." notes={logNotes} errors={errorsIn(form, "logging")}>
          <GroupError form={form} name="logging" />
          <SettingField label="Record request waterfalls" help="Keep operation timings with each query its profile logs. This increases log size." provenance={edgeProvenance("logging.query_waterfall", v, live.view)} onReset={() => live.reset("logging.query_waterfall")} {...form.field("logging.query_waterfall")}>
            {(control) => <Checkbox {...control} checked={v["logging.query_waterfall"]} onCheckedChange={(c) => form.set("logging.query_waterfall", c === true)} />}
          </SettingField>
          <SettingField
            label="Keep waiting records for"
            help="How long the edge keeps log records core has not taken yet."
            provenance={{ source: "managed", reason: "Follows the query log retention in Settings; it cannot be set per edge." }}
            effective={
              <>
                {current.logging?.retention_h ?? 72} hours.{" "}
                <Link to="/settings" search={{ tab: "retention" }} className="underline underline-offset-2">
                  Retention settings
                </Link>
              </>
            }
          />
          <NumberSetting form={form} name="logging.spool_after_s" live={live} help="When core has not taken a batch for this long, the edge writes the waiting records to disk and keeps them there until core takes them." />
          <NumberSetting form={form} name="logging.spool_max_mib" live={live} help="Disk space for those records in the edge's data folder. When it is full the oldest records are dropped and the query log has a gap." />
          <SettingField
            label={LABELS["logging.ssd_spool_max_mib"] ?? "SSD space for waiting log records"}
            help="The same on the edge's SSD, where it has one."
            provenance={edgeProvenance("logging.ssd_spool_max_mib", v, live.view)}
            onReset={() => live.reset("logging.ssd_spool_max_mib")}
            effective={v["logging.ssd_spool_max_mib"].trim() === "" ? "No limit beyond the SSD's free space." : undefined}
            {...form.field("logging.ssd_spool_max_mib")}
          >
            {(control) => <UnitInput {...control} value={v["logging.ssd_spool_max_mib"]} onChange={(x) => form.set("logging.ssd_spool_max_mib", x)} unit="MiB" placeholder="No limit" />}
          </SettingField>
          <NumberSetting form={form} name="logging.batch_max" live={live} help="The most log records sent to core in one request." />
        </FormSection>

        <FormSection title="Replace the key" advanced description="For a reinstalled machine that has a new key." notes={v.key !== (edge.key ?? "") ? [{ label: "Key fingerprint", value: "changed" }] : []} errors={errorsIn(form, "key")}>
          <Field
            label="Key fingerprint"
            required
            help={
              <>
                What <Mono>picket-edge key</Mono> prints on the machine. Core accepts only the machine that holds this key as this edge.
              </>
            }
            {...form.field("key")}
          >
            {(control) => <Input {...control} value={v.key} onChange={(e) => form.set("key", e.target.value)} autoComplete="off" spellCheck={false} className="max-w-xl font-mono" />}
          </Field>
        </FormSection>

        <ImpactNote lines={edgeImpact(v, current)} />
      </FormShell>
      <OutcomeNote outcome={out.outcome} onDismiss={out.clear} />
      <AlertDialog open={asking !== null} onOpenChange={(o) => !o && asking?.answer(false)}>
        <AlertDialogContent data-slot="replace-confirm">
          <AlertDialogHeader>
            <AlertDialogTitle>Saving yours replaces a change made elsewhere</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-2 text-body text-foreground">
                <p>Since you opened this edge, settings you changed were also changed elsewhere. Saving yours does this:</p>
                <ul className="list-disc space-y-0.5 pl-5">
                  {(asking?.lines ?? []).map((l) => (
                    <li key={l}>{l}</li>
                  ))}
                </ul>
                <p className="text-small text-muted-foreground">To keep the other change, go back and choose Load the latest, then make your changes again.</p>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel onClick={() => asking?.answer(false)}>Go back</AlertDialogCancel>
            <AlertDialogAction onClick={() => asking?.answer(true)}>Save mine over it</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <DeleteEdgeConfirm edge={current} open={deleting} onOpenChange={setDeleting} listeners={listeners} assigned={assigned} onConfirm={() => {
        void out.run({ doing: "Deleting the edge…", done: "The edge was deleted", failed: "The edge was not deleted" }, () => remove.mutateAsync(undefined)).then((ok) => {
          if (ok === undefined) return;
          guard.allowNext();
          onDeleted();
        });
      }} />
    </>
  );
}
