import * as React from "react";
import { Link } from "@tanstack/react-router";
import { Trash2Icon } from "lucide-react";
import type { usePageDraftGuard } from "@/components/patterns/drafts";
import { Field } from "@/components/patterns/field";
import { FormSection, When, type SectionNote } from "@/components/patterns/form";
import { FormShell, useFormState, type FormApi } from "@/components/patterns/form-shell";
import { ConfirmImpact, ImpactNote, type Consumer } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { IdSelect } from "@/components/patterns/select";
import { SettingField, type Provenance } from "@/components/patterns/setting-field";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { client, unwrap } from "@/api/http";
import { useControllerStatus, qk, saveEdgeComposed, useEdgeInterfaceCheck, useEdgeMutation, useEntities } from "@/api/queries";
import { StaleEntity } from "@/api/errors";
import type { Composed } from "@/api/queries/entities";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { deepEqual } from "@/lib/merge";
import { at, mergeIntents, overlapsOf, sameJson } from "@/features/lists/inherit";
import { usableIntent } from "@/features/profiles/data";
import type { EdgeDef, EdgeStatusView, EdgeView, ListenerDef, ResolvedView } from "@/api/types";
import { QueryView } from "@/components/patterns/states";
import { useQuery } from "@tanstack/react-query";
import { schemaDefault } from "@/lib/provenance";
import { FW_MODE, PLATFORM, label, options } from "@/lib/terms";
import { endFollow, followEffects, type Follow } from "@/features/rollout/follow";
import { followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { Choice } from "@/features/network/choice";
import { inventorySignature } from "@/features/network/freshness";
import { SettingsInterfaceCheck } from "@/features/network/interface-inventory";
import { InterfacePicker, type InterfaceSource } from "@/features/network/interface-picker";
import { inventoryOf, isInterfaceName } from "@/features/network/inventory";
import { UnitInput, rangeText, wholeNumber } from "@/features/network/unit-input";
import { KEY_RE, overlayDefault, verdictTotal } from "./facts";
import { edgeFollowKey } from "./search";

type Platform = NonNullable<EdgeView["platform"]>;
type FwMode = "enforce" | "monitor" | "off";
const MAX_INTERFACES_PER_SETTING = 64; // picket_api::edge_limits::FIREWALL_INTERFACES
const TOO_MANY_INTERFACES = `Choose at most ${MAX_INTERFACES_PER_SETTING} interfaces.`;

/** A number setting: its range as core checks it, and its unit. Keyed by core's field path. */
const NUMBERS = {
  bundle_budget_mib: { min: 16, max: 65_536, unit: "MiB" },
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
  platform: Platform;
  auto_update: boolean;
  "logging.query_waterfall": boolean;
  /** Empty: the platform's own default. */
  overlay_budget_mib: string;
  "firewall.interfaces": { name: string; mode: FwMode }[];
  "unifi.site": string | null;
  networks: NonNullable<EdgeDef["unifi"]>["networks"];
  gateway: NonNullable<EdgeDef["unifi"]>["gateway"];
  redirect: boolean;
  "unifi.redirect.interfaces": string[];
  redirect_ipv6: boolean;
  /** Empty: no limit beyond the SSD's free space. */
  "logging.ssd_spool_max_mib": string;
  /** The settings this edge sets here (#71, core's `config::edge_live`), by path, sorted; the others it inherits. */
  $overrides: string[];
};

/** The settings an edge inherits (#71): from the release's defaults, the overlay budget from its platform. */
export const INHERITED_FIELDS = [...NUMBER_FIELDS, "auto_update", "overlay_budget_mib", "logging.query_waterfall", "logging.ssd_spool_max_mib"] as const;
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

/** What the edge inherits at a path (core's `inherited`), the overlay budget from the draft's platform. */
function inheritedAt(view: Pick<ResolvedView, "inherited"> | undefined, path: InheritedField, platform: Platform): unknown {
  let cur: unknown = view?.inherited;
  for (const k of path.split(".")) cur = cur !== null && typeof cur === "object" ? (cur as Record<string, unknown>)[k] : undefined;
  // The platform's budget as core states it (its preset layer); this release's numbers only while
  // core's view is not read.
  if (path === "overlay_budget_mib") return typeof cur === "number" ? cur : overlayDefault(platform);
  return cur === undefined ? schemaDefault("EdgeDef", path) : cur;
}

/** The text a field shows for an inherited value. */
function inheritedText(view: Pick<ResolvedView, "inherited"> | undefined, path: InheritedField, platform: Platform): string | boolean {
  if (path === "overlay_budget_mib") return "";
  const x = inheritedAt(view, path, platform);
  if (path === "auto_update" || path === "logging.query_waterfall") return x === true;
  return typeof x === "number" ? String(x) : "";
}

/** Fields held under another name than core's path for them. */
const PATHS: Partial<Record<keyof EdgeValues, string>> = { redirect: "unifi.redirect", redirect_ipv6: "unifi.redirect.ipv6" };

const LABELS: Record<string, string> = {
  name: "Name",
  key: "Key fingerprint",
  platform: "Platform",
  auto_update: "Software updates",
  bundle_budget_mib: "Memory for bundles",
  overlay_budget_mib: "Memory for recent changes",
  verdict_budget_mib: "Memory planned for lookup verdicts",
  "firewall.interfaces": "Networks the destination firewall covers",
  "firewall.ack_wait_ms": "Wait for the firewall before answering",
  "unifi.site": "UniFi site ID",
  "unifi.redirect": "Port-53 redirect check",
  "unifi.redirect.interfaces": "Networks the redirect covers",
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

function valuesOf(e: EdgeView, overrides: readonly string[] = [], stored?: unknown): EdgeValues {
  // Set here to the platform's budget (`null`): the field stays empty, and a save keeps the null,
  // although what the edge runs with is the platform's number.
  const budgetNull = stored !== null && typeof stored === "object" && (stored as Record<string, unknown>).overlay_budget_mib === null;
  return {
    $overrides: [...overrides].sort((a, b) => a.localeCompare(b)),
    name: e.name ?? "",
    key: e.key ?? "",
    platform: e.platform ?? "unifi",
    auto_update: e.auto_update ?? true,
    "logging.query_waterfall": e.logging?.query_waterfall ?? false,
    bundle_budget_mib: num("bundle_budget_mib", e.bundle_budget_mib),
    // Empty while inherited: the field shows the draft's platform's budget as its placeholder.
    overlay_budget_mib: overrides.includes("overlay_budget_mib") && !budgetNull && typeof e.overlay_budget_mib === "number" ? String(e.overlay_budget_mib) : "",
    verdict_budget_mib: num("verdict_budget_mib", e.verdict_budget_mib),
    "firewall.interfaces": (e.firewall?.interfaces ?? []).map((i) => ({ name: i.name ?? "", mode: i.mode ?? "monitor" })),
    "firewall.ack_wait_ms": num("firewall.ack_wait_ms", e.firewall?.ack_wait_ms),
    "unifi.site": e.unifi?.site ?? null,
    networks: e.unifi?.networks,
    gateway: e.unifi?.gateway,
    redirect: !!e.unifi?.redirect,
    "unifi.redirect.interfaces": e.unifi?.redirect?.interfaces ?? [],
    redirect_ipv6: e.unifi?.redirect?.ipv6 ?? true,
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

/** The plain-DNS listeners on an edge whose accepted networks cover every redirected interface. */
export function redirectCovered(edge: string, interfaces: string[], listeners: ListenerDef[]): boolean {
  return listeners.some((l) => l.proto === "dns" && (l.edges ?? []).includes(edge) && interfaces.every((i) => (l.interfaces ?? []).includes(i)));
}

/** The form's own checks, by core's field paths (config/validate.rs `edge_rules`). */
export function validateEdge(v: EdgeValues, edge: string, listeners: ListenerDef[] | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (v.name.trim() === "") out.name = "Give the edge a name.";
  if (!KEY_RE.test(v.key.trim())) out.key = "Not a key fingerprint: SHA256: followed by 43 letters, digits, + or /.";
  for (const f of NUMBER_FIELDS) {
    const r = NUMBERS[f];
    if (wholeNumber(v[f], r.min, r.max) === null) out[f] = rangeText(r.min, r.max, r.unit);
  }
  if (v.overlay_budget_mib.trim() !== "" && wholeNumber(v.overlay_budget_mib, 1, 4096) === null) out.overlay_budget_mib = `${rangeText(1, 4096, "MiB")} Leave it empty for the platform's default.`;
  if (v["logging.ssd_spool_max_mib"].trim() !== "" && wholeNumber(v["logging.ssd_spool_max_mib"], 1, 1_048_576) === null) out["logging.ssd_spool_max_mib"] = `${rangeText(1, 1_048_576, "MiB")} Leave it empty for no limit.`;
  const names = v["firewall.interfaces"].map((i) => i.name);
  if (v["unifi.site"] && (names.length || (v.platform === "unifi" && v.redirect))) {
    out["unifi.site"] = "Turn off the standalone redirect check and remove manual firewall interfaces before switching to per-network policies.";
  }
  const bad = names.filter((n) => !isInterfaceName(n));
  if (names.length > MAX_INTERFACES_PER_SETTING) out["firewall.interfaces"] = TOO_MANY_INTERFACES;
  else if (bad.length > 0) out["firewall.interfaces"] = `Not an interface name: ${bad.join(", ")}. A name has 1 to 15 characters without spaces, / or :.`;
  else if (new Set(names).size !== names.length) out["firewall.interfaces"] = "An interface is listed twice.";
  if (v.platform === "unifi" && v.redirect) {
    const on = v["unifi.redirect.interfaces"];
    const wrong = on.filter((n) => !isInterfaceName(n));
    if (names.length === 0) out["unifi.redirect"] = "The check is made by the edge's firewall helper, which runs only when the destination firewall covers a network. Add a network above (its mode can be Off), or turn the check off.";
    if (on.length === 0) out["unifi.redirect.interfaces"] = "List the networks whose port-53 traffic the gateway redirects to this edge.";
    else if (on.length > MAX_INTERFACES_PER_SETTING) out["unifi.redirect.interfaces"] = TOO_MANY_INTERFACES;
    else if (wrong.length > 0) out["unifi.redirect.interfaces"] = `Not an interface name: ${wrong.join(", ")}.`;
    else if (listeners && !redirectCovered(edge, on, listeners)) out["unifi.redirect.interfaces"] = "One plain-DNS listener on this edge must accept queries from all of these networks: the redirect sends their port-53 traffic to it. Add them to that listener's networks first.";
  }
  return out;
}

/**
 * What a save sends (#71): the edge's intent. Its identity, platform and host fields (the
 * networks and interfaces it covers, the redirect check), and the settings it sets here only, so
 * what it leaves out keeps following the release's defaults and its platform's, and saving an
 * unrelated edit never turns an inherited value into an override.
 */
function bodyOf(v: EdgeValues): EdgeDef {
  const body: Record<string, unknown> = {
    name: v.name.trim(),
    key: v.key.trim(),
    platform: v.platform,
    firewall: { interfaces: v["firewall.interfaces"] },
    // The redirect check exists on UniFi only; on another platform it is not sent.
    unifi: {
      ...(v["unifi.site"] ? { site: v["unifi.site"] } : {}),
      ...(v.networks?.length ? { networks: v.networks } : {}),
      ...(v.gateway ? { gateway: v.gateway } : {}),
      redirect: v.platform === "unifi" && v.redirect ? { interfaces: v["unifi.redirect.interfaces"], ipv6: v.redirect_ipv6 } : null,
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
  // Set here but empty: an explicit null, the platform's budget (it round-trips as stored).
  if (f === "overlay_budget_mib") return v[f].trim() === "" ? null : wholeNumber(v[f], 1, 4096);
  if (f === "logging.ssd_spool_max_mib") return v[f].trim() === "" ? null : wholeNumber(v[f], 1, 1_048_576);
  return wholeNumber(v[f], NUMBERS[f].min, NUMBERS[f].max) ?? 0;
}

const withUnit = (n: number, unit: string) => `${n.toLocaleString("en-US")} ${unit}`;

/**
 * Where an edge setting's value comes from (#71): Set here when the edge's intent sets it (core's
 * `stored`, kept in `$overrides`), even when that equals what it inherits, with what Reset brings
 * back; otherwise From preset (the overlay budget, from the platform) or Default. The log
 * retention is managed from Settings and has no provenance here.
 */
export function edgeProvenance(path: InheritedField, v: Pick<EdgeValues, "$overrides" | "platform">, view: Pick<ResolvedView, "inherited"> | undefined): Provenance | undefined {
  const platformDefault = `The ${label(PLATFORM, v.platform)} default`;
  if (!v.$overrides.includes(path)) return path === "overlay_budget_mib" ? { source: "preset", preset: label(PLATFORM, v.platform), id: v.platform } : { source: "default" };
  const x = inheritedAt(view, path, v.platform);
  if (path === "overlay_budget_mib") return { source: "override", inherited: withUnit(Number(x), "MiB"), inheritedFrom: platformDefault };
  if (path === "logging.ssd_spool_max_mib") return { source: "override", inherited: typeof x === "number" ? withUnit(x, "MiB") : "no limit beyond the SSD's free space" };
  if (path === "auto_update" || path === "logging.query_waterfall") return { source: "override", inherited: x === true ? "on" : "off" };
  return { source: "override", inherited: typeof x === "number" ? withUnit(x, NUMBERS[path].unit) : undefined };
}

/** An omitted interface list is equivalent to the empty list a save sends. */
export function withFirewallInterfaces(stored: unknown): Record<string, unknown> {
  const intent = stored !== null && typeof stored === "object" && !Array.isArray(stored) ? (stored as Record<string, unknown>) : {};
  const fw = intent.firewall !== null && typeof intent.firewall === "object" && !Array.isArray(intent.firewall) ? (intent.firewall as Record<string, unknown>) : {};
  return { ...intent, firewall: { interfaces: [], ...fw } };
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
  managed: ["id", "name", "key", "platform", "created_at", "unifi"],
  sent: ["name", "key", "platform", "unifi"],
  // The UniFi redirect exists on UniFi only and needs the edge's firewall interfaces: the
  // platform, the redirect and the firewall are taken from one side, or asked about.
  together: ["platform", "unifi", "firewall"],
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

/** `POST edge-drafts/resolve` for a platform: what an edge on it inherits, while the draft's platform is not the saved one's. */
function useDraftPlatformView(platform: Platform, enabled: boolean) {
  return useQuery({
    queryKey: ["edge-draft", platform],
    queryFn: ({ signal }) => unwrap(client.POST("/api/ui/v1/edge-drafts/resolve", { body: { platform }, signal })),
    enabled,
    staleTime: Infinity,
  });
}

/** Live defaults for the edge form (#71): what Reset brings back, and marking a change as set here. */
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
type NoteField = NumberField | "overlay_budget_mib" | "logging.ssd_spool_max_mib" | "logging.query_waterfall";

/**
 * The settings of a section set here (#71), for its collapsed summary ("Set here: …"): each with
 * its value, and said to be the same as what it would inherit where it is, so a value pinned at
 * its default reads apart from one changed.
 */
function changed(v: EdgeValues, fields: NoteField[], view: Pick<ResolvedView, "inherited"> | undefined): SectionNote[] {
  const words = (f: NoteField) => {
    if (f === "logging.query_waterfall") return v[f] ? "On" : "Off";
    if (Object.hasOwn(NUMBERS, f)) return withUnit(Number(v[f]) || 0, NUMBERS[f as NumberField].unit);
    if (v[f] !== "") return `${v[f]} MiB`;
    // Set here to null: the overlay budget is then the platform's, as core states it; the SSD
    // spool has no limit of its own.
    return f === "overlay_budget_mib" ? `${String(inheritedAt(view, "overlay_budget_mib", v.platform))} MiB, the default on ${label(PLATFORM, v.platform)}` : "no limit";
  };
  const asInherited = (f: NoteField) => {
    const x = inheritedAt(view, f, v.platform);
    if (f === "logging.query_waterfall") return v[f] === (x === true);
    if (f === "overlay_budget_mib" || f === "logging.ssd_spool_max_mib") return v[f] !== "" && Number(v[f]) === x;
    return v[f].trim() !== "" && Number(v[f]) === x;
  };
  return fields.filter((f) => v.$overrides.includes(f)).map((f) => ({ label: LABELS[f] ?? f, value: asInherited(f) ? `${words(f)}, the same as it would inherit` : words(f) }));
}

const errorsIn = (form: FormApi<EdgeValues>, prefix: string) => Object.keys(form.errors).filter((k) => k === prefix || k.startsWith(`${prefix}.`)).length;

/** Check both interface settings together, then show each picker its own result. */
function useSettingsInterfaceCheck(id: string, v: EdgeValues, firewallNames: string[], status: EdgeStatusView | undefined, enabled: boolean) {
  const redirectNames = v.platform === "unifi" && v.redirect ? v["unifi.redirect.interfaces"] : [];
  const checkable = [firewallNames, redirectNames].filter((names) => names.length <= MAX_INTERFACES_PER_SETTING).flat();
  const check = useEdgeInterfaceCheck(id, checkable, inventorySignature(status), enabled);
  const inventory = inventoryOf(status);
  const checkNames = (names: string[]) => {
    if (names.length > MAX_INTERFACES_PER_SETTING) return <p className="text-small text-attention-foreground">{TOO_MANY_INTERFACES}</p>;
    return <SettingsInterfaceCheck check={check} names={names} reportState={inventory.state} />;
  };
  return { inventory, checkNames };
}

function edgeImpact(v: EdgeValues, edge: EdgeView) {
  const fw = v["firewall.interfaces"];
  const enforcing = fw.filter((i) => i.mode === "enforce").map((i) => i.name);
  return [
    v.key.trim() !== (edge.key ?? "") && "The machine that holds the old key can no longer connect as this edge; the one that holds the new key can.",
    v.platform !== edge.platform && `The platform changes to ${label(PLATFORM, v.platform)}: ${v.platform === "unifi" ? "the UniFi options apply" : "the UniFi options no longer apply, and the port-53 redirect check is removed"}.`,
    enforcing.length > 0 && `On ${enforcing.join(", ")} devices whose profile uses the destination firewall can connect only to addresses a DNS answer gave them.`,
    fw.length === 0 && (edge.firewall?.interfaces ?? []).length > 0 && "The destination firewall is no longer in effect on any network of this edge.",
    "The edge gets the change with its next configuration; an offline edge follows when it reconnects. This page then shows whether it applied it.",
  ];
}

/**
 * An edge's settings: who it is, what its destination firewall covers, and its budgets and
 * limits. Sections for UniFi are shown on UniFi only. Saving is followed to the edge with the
 * shared rollout chain; deleting says which listeners lose this edge.
 */
export function EdgeSettings(props: Readonly<{ edge: EdgeView; status: EdgeStatusView | undefined; statusLoading?: boolean; active: boolean; guard: ReturnType<typeof usePageDraftGuard>; onDeleted: () => void }>) {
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
      effect={[
        "Core forgets its key, so the machine can no longer connect or receive changes. Core removes it from every assigned listener.",
        edge.unifi?.site
          ? "The running edge will refuse DNS when its assignment expires. Check Networks for outstanding redirect cleanup before stopping the edge."
          : "The running edge keeps answering from its last configuration.",
        edge.unifi?.networks?.some((p) => p.redirect === "manage")
          ? "Managed redirects can still send DNS to this edge. Turn them off and verify removal in UniFi first."
          : "",
      ].filter(Boolean).join(" ")}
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

/** `GET edges/{id}/resolved`: the edge's intent, what it inherits from the defaults and its platform, and where each setting comes from. */
export function useEdgeResolved(id: string) {
  return useQuery({
    queryKey: edgeResolvedKey(id),
    queryFn: async ({ signal }) => usableIntent(await unwrap(client.GET("/api/ui/v1/edges/{id}/resolved", { params: { path: { id } }, signal }))),
    enabled: id !== "",
  });
}

function EdgeSettingsForm({ edge, view, status, statusLoading, active, guard, onDeleted }: Readonly<{ edge: EdgeView; view: ResolvedView; status: EdgeStatusView | undefined; statusLoading?: boolean; active: boolean; guard: ReturnType<typeof usePageDraftGuard>; onDeleted: () => void }>) {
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
  const start = React.useMemo(() => valuesOf(current, edgeOverridesOf(view.stored), view.stored), [current, view]);
  const raw = useFormState<EdgeValues, Snapshot>({
    initial: start,
    // What the draft was started from: the edge and core's view of it. A save reads core's view
    // again in the edge's turn of the write queue and checks its intent and settings are still
    // those (its status and listeners change by themselves and are not compared), so a change made
    // elsewhere, one that only sets a value equal to its default included, is asked about instead
    // of written over.
    source: snapshot,
    validate: (v) => {
      const errors = validateEdge(v, id, listeners.data);
      if (v.networks?.length && (v.platform !== edge.platform || v["unifi.site"] !== (edge.unifi?.site ?? null))) {
        errors["unifi.site"] = "Turn off redirection and destination access in Networks before moving these policies to another site or platform.";
      } else if (v.gateway && (v.platform !== edge.platform || v["unifi.site"] !== (edge.unifi?.site ?? null))) {
        errors["unifi.site"] = "Clear gateway destination settings before switching the site or platform.";
      }
      return errors;
    },
    paths: PATHS,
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
        // said first, and asked again if either side's value there moved since.
        // A firewall list the stored intent leaves out is empty, as a save sends it: only a list
        // changed there is a change made elsewhere. An edge stored without `unifi` keeps it out
        // of the comparison while the draft did not change it.
        const theirs = withFirewallInterfaces(now.stored);
        const [ancestor, mineBody] = withoutUnchangedUnifi(bodyOf(valuesOf(from.edge, edgeOverridesOf(from.view.stored), from.view.stored)), mine, from.view.stored);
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
      // An emptied overlay budget goes back to the platform's.
      mark(field, !(field === "overlay_budget_mib" && value === ""));
    },
  };
  // What the draft's platform gives: core's view of this edge while it keeps its platform, core's
  // view of a draft on another one once it is changed (its preset layer, the overlay budget).
  const savedPlatform = view.chain.find((l) => l.layer === "preset")?.id ?? edge.platform;
  const draftView = useDraftPlatformView(raw.values.platform, raw.values.platform !== savedPlatform);
  const platformView = raw.values.platform === savedPlatform ? view : (draftView.data ?? undefined);
  const live: EdgeLive = {
    view: platformView,
    reset: (path) => {
      raw.set(path, inheritedText(platformView, path, raw.values.platform));
      mark(path, false);
    },
  };
  const v = form.values;
  const controller = useControllerStatus();
  const unifi = v.platform === "unifi";
  const integrated = !!v["unifi.site"];
  const [clearPolicies, setClearPolicies] = React.useState(false);
  const fw = v["firewall.interfaces"];
  const firewallNames = fw.map((i) => i.name);
  const { inventory, checkNames } = useSettingsInterfaceCheck(id, v, firewallNames, status, active && !statusLoading);
  const source: InterfaceSource[] = [{ edge: id, name: edge.name || id, inventory, loading: statusLoading, online: status ? status.online : (edge.status?.online ?? null) }];
  // Names the configuration already uses on this edge: offered while typing, not a report.
  const mine = (listeners.data ?? []).filter((l) => (l.edges ?? []).includes(id));
  const known = [...new Set([...mine.flatMap((l) => l.interfaces ?? []), ...fw.map((i) => i.name)])];
  const total = verdictTotal(profiles.data, providers.data);
  const budget = wholeNumber(v.verdict_budget_mib, 1, 4096);
  const over = total !== null && budget !== null && total > budget;
  const assigned = consumersOf(id, listeners.data);
  const setFw = (names: string[]) =>
    form.set(
      "firewall.interfaces",
      names.map((n) => fw.find((i) => i.name === n) ?? { name: n, mode: "monitor" }),
    );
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
        actions={
          <Button type="button" variant="outline" className="text-critical-foreground" onClick={() => setDeleting(true)} disabled={out.busy}>
            <Trash2Icon /> Delete edge
          </Button>
        }
      >
        <FormSection title="The edge">
          <Field label="Name" required help="How the edge is shown in lists, alerts and the query log's scope." {...form.field("name")}>
            {(control) => <Input {...control} value={v.name} onChange={(e) => form.set("name", e.target.value)} autoComplete="off" className="max-w-md" />}
          </Field>
          <Choice<Platform>
            legend="Platform"
            help="What the edge runs on. It decides which settings apply and some defaults."
            options={[
              { value: "unifi", label: label(PLATFORM, "unifi"), help: "A UniFi gateway. Adds the check of the gateway's port-53 redirect." },
              { value: "debian", label: label(PLATFORM, "debian"), help: "A Debian server or virtual machine." },
            ]}
            value={v.platform}
            onChange={(p) => form.set("platform", p)}
            field={form.field("platform")}
          />
          <Field label={LABELS["unifi.site"]} help="Enter the controller’s stable site ID or choose a reported site. Leave empty for standalone operation. DNS starts blocked until the edge verifies the site’s assignments." {...form.field("unifi.site")}>
            {(control) => (
              <>
                <Input {...control} value={v["unifi.site"] ?? ""} list={`${control.id}-sites`} autoComplete="off" spellCheck={false}
                  placeholder="Standalone" className="max-w-md font-mono" onChange={(event) => form.set("unifi.site", event.target.value.trim() || null)} />
                <datalist id={`${control.id}-sites`}>
                  {controller.data?.sites.map((s) => <option key={s.id} value={s.id} label={s.desc ?? s.name ?? s.id} />)}
                </datalist>
              </>
            )}
          </Field>
          {controller.error && <p role="alert">The controller’s site list is unavailable. Check the site ID before saving.</p>}
          {!!v.networks?.length && <div>
            <Button type="button" variant="outline" onClick={() => setClearPolicies(true)}>Clear network policies</Button>
            <ConfirmImpact
              open={clearPolicies} onOpenChange={setClearPolicies}
              title="Clear all network policies for this edge?"
              effect="Saving removes DNS redirection and destination settings. Picket will request cleanup of managed redirects. If the controller is disconnected, check UniFi and remove leftover redirects before stopping the edge. UniFi blocks remain in place."
              consumers={{ state: "known", items: v.networks.map((p) => ({ kind: "Network", label: p.network })) }}
              none="No network policies." confirmLabel="Clear network policies" destructive
              onConfirm={() => { form.set("networks", []); setClearPolicies(false); }}
            />
          </div>}
          {v.gateway && <div className="space-y-2 text-small">
            <p>Gateway destination mode · {v.gateway.mode ?? "off"}. Clearing these settings turns it off and removes the additional protected destinations and management checks when saved. UniFi blocks remain in place.</p>
            <Button type="button" variant="outline" onClick={() => form.set("gateway", undefined)}>Clear gateway settings</Button>
          </div>}
          {edge.unifi?.site && v["unifi.site"] !== edge.unifi.site && (
            <output className="text-small text-attention-foreground">
              {v["unifi.site"] ? "Assignments stay with the original site. Check access on the new site before switching." : "Clearing the site switches this edge to its standalone assignments."}
            </output>
          )}
          {status?.hello?.platform && status.hello.platform !== v.platform && (
            <output className="text-small text-attention-foreground">
              The edge itself reports the platform <SafeText mono>{status.hello.platform}</SafeText>.
            </output>
          )}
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
          {integrated && (
            <p className="text-small">
              Manage DNS redirection and destination access per network in{" "}
              <Link to="/networks" search={{ edge: id }} className="underline underline-offset-2">Networks</Link>.
              Verify removal of managed redirects before switching sites or stopping this edge.
            </p>
          )}
          {(!integrated || fw.length > 0) && <Field
            label={LABELS["firewall.interfaces"]}
            help="The interfaces of those networks on the edge, for example br0. Each has its own mode below."
            {...form.field("firewall.interfaces")}
          >
            {(control) => <InterfacePicker selectionCheck={checkNames(firewallNames)} value={firewallNames} onChange={setFw} sources={source} suggestions={known} control={control} />}
          </Field>}
          {fw.length > 0 && (
            <fieldset className="grid gap-1.5">
              <legend className="mb-1.5 text-body font-medium">Mode of each network</legend>
              <ul className="divide-y rounded-md border">
                {fw.map((i) => (
                  <li key={i.name} className="flex flex-wrap items-center gap-x-3 gap-y-1.5 px-3 py-2">
                    <label htmlFor={`${form.field("firewall.interfaces").id}-mode-${i.name}`} className="min-w-24 text-body">
                      <Mono>{i.name}</Mono>
                    </label>
                    <IdSelect
                      id={`${form.field("firewall.interfaces").id}-mode-${i.name}`}
                      value={i.mode}
                      onChange={(m) => form.set("firewall.interfaces", fw.map((x) => (x.name === i.name ? { ...x, mode: (m ?? "monitor") as FwMode } : x)))}
                      options={options(FW_MODE).map((o) => ({ value: o.value, label: o.label }))}
                      className="w-40"
                    />
                    <span className="text-small text-muted-foreground">{FW_MODE[i.mode]?.help ?? "The firewall does nothing on this network."}</span>
                  </li>
                ))}
              </ul>
            </fieldset>
          )}
          {unifi && (
            <p className="text-small text-muted-foreground">
              Set permanent exceptions in UniFi. They do not bypass DNS interception or strict firewall confirmation.
              With strict confirmation enabled, an unconfirmed entry can cause SERVFAIL even if UniFi permits the connection.
            </p>
          )}
          <NumberSetting
            form={form}
            name="firewall.ack_wait_ms"
            live={live}
            help="How long an answer waits for the firewall to let its addresses through before it is sent anyway. Longer avoids a first connection that fails; shorter keeps answers fast when the firewall is slow."
          />
        </FormSection>

        <When applies={unifi && (!integrated || v.redirect)}>
          <FormSection title="Port-53 redirect check" description="A UniFi gateway can send every device's plain DNS traffic to this edge, whatever DNS server the device was told to use. Picket does not make that rule; it checks that all TCP and UDP port-53 traffic on the networks it covers (IPv6 only when that is on) is redirected to the DNS listener's port, at the address the listener is bound to or, for a listener bound to all addresses, at one of the gateway's own addresses, and reports when it can't verify that, for example when an earlier NAT rule sends some of it elsewhere.">
            <div className="grid gap-1.5">
              <div className="flex items-start gap-2.5">
                <Checkbox id={form.field("unifi.redirect").id} checked={v.redirect} onCheckedChange={(c) => form.set("redirect", c === true)} aria-describedby={form.errors["unifi.redirect"] ? `${form.field("unifi.redirect").id}-error` : undefined} className="mt-0.5" />
                <label htmlFor={form.field("unifi.redirect").id} className="text-body">
                  Check that the gateway redirects port 53 to this edge
                </label>
              </div>
              {form.errors["unifi.redirect"] && (
                <p id={`${form.field("unifi.redirect").id}-error`} role="alert" className="text-small text-critical-foreground">
                  {form.errors["unifi.redirect"]}
                </p>
              )}
            </div>
            <When applies={v.redirect}>
              <Field
                label={LABELS["unifi.redirect.interfaces"]}
                required
                help="The interfaces whose port-53 traffic the gateway redirects. One plain-DNS listener on this edge must accept queries from all of them."
                {...form.field("unifi.redirect.interfaces")}
              >
                {(control) => <InterfacePicker selectionCheck={checkNames(v["unifi.redirect.interfaces"])} value={v["unifi.redirect.interfaces"]} onChange={(x) => form.set("unifi.redirect.interfaces", x)} sources={source} suggestions={known} control={control} />}
              </Field>
              <div className="flex items-start gap-2.5">
                <Checkbox id={`${form.field("unifi.redirect").id}-ipv6`} checked={v.redirect_ipv6} onCheckedChange={(c) => form.set("redirect_ipv6", c === true)} aria-describedby={`${form.field("unifi.redirect").id}-ipv6-help`} className="mt-0.5" />
                <div>
                  <label htmlFor={`${form.field("unifi.redirect").id}-ipv6`} className="cursor-pointer text-body">
                    The redirect covers IPv6 too
                  </label>
                  <p id={`${form.field("unifi.redirect").id}-ipv6-help`} className="text-small text-muted-foreground">
                    When off, the edge rejects plain DNS over IPv6 on these networks, so devices fall back to IPv4 and are filtered.
                  </p>
                </div>
              </div>
            </When>
          </FormSection>
        </When>

        <FormSection title="Memory" advanced inherits description="How much of the edge's memory Picket's data may take." notes={budgetNotes} errors={errorsIn(form, "bundle_budget_mib") + errorsIn(form, "overlay_budget_mib") + errorsIn(form, "verdict_budget_mib")} warning={over ? `Lookup providers checked before answering may take ${total} MiB, above the ${budget} MiB planned here.` : null}>
          <NumberSetting form={form} name="bundle_budget_mib" live={live} help="The most memory the edge uses for the bundles it holds in memory. A bundle version that would pass it is not applied on this edge: the edge keeps the version it had and reports the failure." />
          <SettingField
            label={LABELS.overlay_budget_mib ?? "Overlay budget"}
            help="The most memory for what changed in bundles and lookup verdicts since their last full version."
            provenance={edgeProvenance("overlay_budget_mib", v, live.view)}
            onReset={() => live.reset("overlay_budget_mib")}
            effective={v.overlay_budget_mib.trim() === "" ? `${String(inheritedAt(live.view, "overlay_budget_mib", v.platform))} MiB, the default on ${label(PLATFORM, v.platform)}.` : undefined}
            {...form.field("overlay_budget_mib")}
          >
            {(control) => <UnitInput {...control} value={v.overlay_budget_mib} onChange={(x) => form.set("overlay_budget_mib", x)} unit="MiB" placeholder={String(inheritedAt(live.view, "overlay_budget_mib", v.platform))} />}
          </SettingField>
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
