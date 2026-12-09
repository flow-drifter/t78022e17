// What a profile is, as the Protect area reads and edits it (DESIGN §11 area 2): its values with
// every default filled in, where each value comes from, the checks core makes (so a save round
// trip is saved; core's answer stays the authority), the moves between the trial and the block
// list, who a profile reaches, and how far a trial's figures can be trusted.
import type { Provenance } from "@/components/patterns/setting-field";
import type { DataValue } from "@/components/patterns/data-state";
import type { BundleDef, BundleStatus, ClientDef, ConfigChange, ListenerDef, LookupProviderDef, ProfileDef, ResolvedView, SeenDevice, SourceRef } from "@/api/types";
import { formatNumber, parseDuration } from "@/lib/format";
import { isProfileId, profileIdFromName } from "@/lib/ids";
import { deepEqual } from "@/lib/merge";
import { schemaDefault } from "@/lib/provenance";
import { BLOCK_RESPONSE, CATEGORY, FW_GRANULARITY, FW_CONFIRM, FW_ON_FULL, LOOKUP_TIMING, PRIVATE_REVERSE, QUERY_LOG, RESPONSE_CHECKS, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { devicesUsingProfile } from "@/features/devices/protection";
import { isClientRef } from "@/features/networks/model";

export const PROFILE_SCHEMA = "ProfileDef";

export type LookupTiming = "before_answer" | "after_answer";

export interface Attachment {
  provider: string;
  timing: LookupTiming;
  include_bundles: string[];
  exclude_bundles: string[];
}

/** A profile as the form holds it: every field present, in one key order (the form compares values as text). */
export interface ProfileValues {
  id: string;
  name: string;
  upstream_group: string;
  query_log: string;
  block: string[];
  allow: string[];
  trial_bundles: string[];
  lookup_providers: Attachment[];
  /** Null while the number field is empty. */
  before_answer_budget_ms: number | null;
  block_response: { type: string; ttl: number | null; ipv4: string | null; ipv6: string | null };
  temporary_allows: { self_service: boolean; ips: boolean; max_active: number | null; max_duration: string | null; rate_per_hour: number | null };
  traffic_alerts: { feed_categories: string[]; lookup_providers: string[] | null };
  firewall: { add_entries: boolean; grace_s: number | null; granularity: string; on_full: string; confirm_before_answer: boolean };
  forward_zones: string[];
  private_reverse: string;
  response_checks: string;
  ttl: { min: number | null; max: number | null };
  /** Networks and client entries, as references (decision record 0220, "Networks"). */
  admitted_sources: SourceRef[];
  browser_list: { enabled: boolean };
  /**
   * The behaviour the profile sets here (#71, core's `config::profile_live`), by intent path
   * (`query_log`, `firewall.grace_s`, a whole `block_response` or `ttl`), sorted. Everything else
   * it inherits from the release's defaults, and a save leaves it out.
   */
  $overrides: string[];
}

// ---------------------------------------------------------------------------------------------
// Live defaults (#71, decision record 0220): a profile stores its intent.

/** A profile's identity and relationships: never inherited, always sent. */
export const PROFILE_MANAGED = ["id", "name", "admitted_sources", "allow", "block", "upstream_group", "forward_zones", "lookup_providers", "trial_bundles"] as const;

/** A profile's intent as "Save mine over it" merges it (features/lists/inherit.ts `mergeIntents`). */
export const PROFILE_LAYERS = {
  managed: [...PROFILE_MANAGED, "system"],
  sent: PROFILE_MANAGED,
  together: ["block", "trial_bundles", "lookup_providers"],
  leaves: ["block_response", "ttl"],
  presetGives: () => false,
} as const;

/** A stored intent without `system`, which core sets and a save never sends. */
export function withoutSystem(v: unknown): unknown {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return v;
  return Object.fromEntries(Object.entries(v).filter(([k]) => k !== "system"));
}

/** A setting both sides changed, in words: what saving the draft's value replaces. */
export function replacedLine(path: string, mine: ProfileValues, theirs: ProfileValues): string {
  const f = fieldOf(path);
  const label = f ? FIELDS[f].label : path;
  // Their side as core stores it: a value set there, or (a Reset made there) the value it inherits.
  const inherited = overrideKey(path) !== null && !isSet(path, theirs);
  const there = `${valueWords(path, theirs)}, ${inherited ? "which it inherits since a reset elsewhere" : "set elsewhere"}`;
  // Mine reset here: saving it takes away what is set there, and the profile follows the default.
  if (overrideKey(path) !== null && !isSet(path, mine)) return `${label}: yours follows the default again (${valueWords(path, mine)}), replacing ${there}.`;
  return `${label}: yours, ${valueWords(path, mine)}, replaces ${there}.`;
}

/** The objects a profile sets or inherits whole. */
export const PROFILE_LEAVES = ["block_response", "ttl"] as const;

const isManaged = (top: string) => (PROFILE_MANAGED as readonly string[]).includes(top) || top === "system";

/** The intent path a field's value is set under: the whole object for a leaf; null for an identity or relationship field. */
export function overrideKey(path: string): string | null {
  const top = path.split(".")[0] ?? path;
  if (isManaged(top)) return null;
  if ((PROFILE_LEAVES as readonly string[]).includes(top)) return top;
  return path;
}

const isPlainObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

/** The paths a stored intent sets (core's `stored`), in the form's terms: a leaf whole, managed fields left out. */
export function overridesOf(stored: unknown): string[] {
  const out = new Set<string>();
  const walk = (v: unknown, prefix: string) => {
    if (prefix && overrideKey(prefix) === null) return;
    if (prefix && (PROFILE_LEAVES as readonly string[]).includes(prefix)) {
      out.add(prefix);
      return;
    }
    if (isPlainObject(v) && Object.keys(v).length > 0) {
      for (const [k, x] of Object.entries(v)) walk(x, prefix ? `${prefix}.${k}` : k);
    } else if (prefix) out.add(prefix);
  };
  walk(stored, "");
  return [...out].sort((a, b) => a.localeCompare(b));
}

/** Whether the profile sets the value at a field path here (it, or the leaf around it). */
export function isSet(path: string, v: Pick<ProfileValues, "$overrides">): boolean {
  const key = overrideKey(path);
  if (key === null) return false;
  return v.$overrides.some((o) => o === key || o.startsWith(`${key}.`) || key.startsWith(`${o}.`));
}

/** The form's values with the path set here, or no longer set here. */
export function withOverride(v: ProfileValues, path: string, set: boolean): ProfileValues {
  const key = overrideKey(path);
  if (key === null) return v;
  const rest = v.$overrides.filter((o) => o !== key && !o.startsWith(`${key}.`));
  const next = set ? [...rest, key].sort((a, b) => a.localeCompare(b)) : rest;
  return deepEqual(next, v.$overrides) ? v : { ...v, $overrides: next };
}

/**
 * A whole profile as its intent (#71): its identity and relationships from `p`, and only the
 * behaviour its stored intent (core's `stored`) sets, so a change that moves a bundle (a trial
 * enforced or stopped) never turns what the profile inherits into an override.
 */
export function intentOf(p: ProfileDef, stored: unknown): ProfileDef {
  const out: Record<string, unknown> = isPlainObject(stored) ? { ...stored } : {};
  for (const k of PROFILE_MANAGED) if (p[k] !== undefined) out[k] = p[k];
  return out;
}

/** What a profile inherits (core's `inherited`, or the release's defaults for a new one), as the form holds it. */
export function inheritedValues(view: Pick<ResolvedView, "inherited"> | undefined): ProfileValues {
  return valuesOf((view?.inherited as Partial<ProfileDef> | undefined) ?? undefined);
}

const DEFAULTS = schemaDefault(PROFILE_SCHEMA) as Required<ProfileDef>;

/** The profile's values with core's defaults where it sets none, and the paths it sets here (`$overrides`). */
export function valuesOf(p: Partial<ProfileDef> | undefined, overrides: readonly string[] = []): ProfileValues {
  const d = DEFAULTS;
  const br = { ...d.block_response, ...(p?.block_response ?? {}) };
  const by = { ...d.temporary_allows, ...(p?.temporary_allows ?? {}) };
  const fw = { ...d.firewall, ...(p?.firewall ?? {}) };
  const ttl = { ...d.ttl, ...(p?.ttl ?? {}) };
  return {
    id: p?.id ?? "",
    name: p?.name ?? "",
    upstream_group: p?.upstream_group ?? d.upstream_group,
    query_log: p?.query_log ?? d.query_log,
    block: [...(p?.block ?? [])],
    allow: [...(p?.allow ?? [])],
    trial_bundles: [...(p?.trial_bundles ?? [])],
    lookup_providers: (p?.lookup_providers ?? []).map((a) => ({ provider: a.provider ?? "", timing: a.timing ?? "before_answer", include_bundles: [...(a.include_bundles ?? [])], exclude_bundles: [...(a.exclude_bundles ?? [])] })),
    before_answer_budget_ms: p?.before_answer_budget_ms ?? d.before_answer_budget_ms,
    block_response: { type: br.type ?? "null_ip", ttl: br.ttl ?? 10, ipv4: br.ipv4 ?? null, ipv6: br.ipv6 ?? null },
    temporary_allows: { self_service: by.self_service ?? false, ips: by.ips ?? false, max_active: by.max_active ?? 50, max_duration: by.max_duration ?? "1d", rate_per_hour: by.rate_per_hour ?? 20 },
    traffic_alerts: {
      feed_categories: [...(p?.traffic_alerts?.feed_categories ?? d.traffic_alerts.feed_categories ?? ["security"])],
      lookup_providers: p?.traffic_alerts?.lookup_providers === undefined ? null : p.traffic_alerts.lookup_providers === null ? null : [...p.traffic_alerts.lookup_providers],
    },
    firewall: { add_entries: fw.add_entries ?? true, grace_s: fw.grace_s ?? 120, granularity: fw.granularity ?? "per_device", on_full: fw.on_full ?? "reply_anyway", confirm_before_answer: fw.confirm_before_answer ?? false },
    forward_zones: [...(p?.forward_zones ?? [])],
    private_reverse: p?.private_reverse ?? d.private_reverse,
    response_checks: p?.response_checks ?? d.response_checks,
    ttl: { min: ttl.min ?? 0, max: ttl.max ?? 300 },
    admitted_sources: (p?.admitted_sources ?? d.admitted_sources).map((r) => ({ ...r })),
    browser_list: { enabled: p?.browser_list?.enabled ?? false },
    $overrides: [...overrides].sort((a, b) => a.localeCompare(b)),
  };
}

/**
 * What a save sends (#71): the profile's intent, its identity and relationships and the paths it
 * sets here, so what it leaves out keeps following the release's defaults and saving an
 * unrelated edit never turns an inherited value into an override.
 *
 * Core reads a profile's limits as plain numbers and a plain duration and checks every one of
 * them whatever the profile's other choices are, so an empty one is a save refused with "invalid
 * type: null" and no field. The form checks the ones it shows (`validateProfile`). One it does
 * not show (`hiddenWhy`) can still be empty or out of range, left so before the choice that hid
 * it: that one is sent as the saved profile has it, or as core's default, so a setting nobody
 * can see never keeps a profile from being saved. The same holds for a value that got past the
 * form's checks by a merge with a change made elsewhere.
 */
export function bodyOf(v: ProfileValues, saved?: ProfileDef): ProfileDef {
  const sent = soundValues(v, saved);
  const body: Record<string, unknown> = {};
  for (const k of PROFILE_MANAGED) body[k] = k === "name" ? sent.name.trim() : sent[k];
  for (const path of sent.$overrides) {
    const value = valueAt(sent, path);
    if (value === undefined) continue;
    const keys = path.split(".");
    let cur = body;
    for (const k of keys.slice(0, -1)) {
      if (!isPlainObject(cur[k])) cur[k] = {};
      cur = cur[k] as Record<string, unknown>;
    }
    const last = keys.at(-1) ?? path;
    cur[last] = path === "block_response" ? blockResponseOf(sent.block_response) : value;
  }
  return body;
}

/** A blocked reply as core stores it: the addresses only where they are given. */
function blockResponseOf(b: ProfileValues["block_response"]): Record<string, unknown> {
  const out: Record<string, unknown> = { type: b.type, ttl: b.ttl };
  if (b.ipv4) out.ipv4 = b.ipv4;
  if (b.ipv6) out.ipv6 = b.ipv6;
  return out;
}

/** A copy to start a new profile from: everything but what identifies the original. Its intent comes with it (`overridesOf` the original's `stored`): what the original inherits, the copy inherits. */
export function copyOf(p: ProfileDef): Partial<ProfileDef> {
  const { id: _id, system: _system, ...rest } = p;
  const name = p.name ? `${p.name} copy` : "";
  return { ...rest, name, id: profileIdFromName(name) };
}

// ---------------------------------------------------------------------------------------------
// Fields

export type ProfileTab = "protection" | "settings";

/** Every field the form renders, by its path, with its label and where it lives. */
export const FIELDS = {
  name: { label: "Name", tab: "settings", section: "basics" },
  id: { label: "Id", tab: "settings", section: "basics" },
  upstream_group: { label: "Upstream group", tab: "settings", section: "basics" },
  query_log: { label: "Query log", tab: "settings", section: "basics" },
  block: { label: "Block bundles", tab: "protection", section: "block" },
  allow: { label: "Allow bundles", tab: "protection", section: "allow" },
  trial_bundles: { label: "Bundles on trial", tab: "protection", section: "trial" },
  lookup_providers: { label: "Lookup providers", tab: "protection", section: "lookups" },
  before_answer_budget_ms: { label: "Lookup time budget", tab: "protection", section: "lookups" },
  "block_response.type": { label: "Blocked reply", tab: "settings", section: "blocked" },
  "block_response.ipv4": { label: "IPv4 address", tab: "settings", section: "blocked" },
  "block_response.ipv6": { label: "IPv6 address", tab: "settings", section: "blocked" },
  "block_response.ttl": { label: "Blocked reply lifetime", tab: "settings", section: "blocked" },
  "temporary_allows.self_service": { label: "Temporary allows", tab: "settings", section: "allows" },
  "temporary_allows.ips": { label: "Allow addresses too", tab: "settings", section: "allows" },
  "temporary_allows.max_duration": { label: "Longest allow", tab: "settings", section: "allows" },
  "temporary_allows.max_active": { label: "Active allows per device", tab: "settings", section: "allows" },
  "temporary_allows.rate_per_hour": { label: "New allows per hour", tab: "settings", section: "allows" },
  "traffic_alerts.feed_categories": { label: "Feed categories that alert", tab: "settings", section: "alerts" },
  "traffic_alerts.lookup_providers": { label: "Lookup providers that alert", tab: "settings", section: "alerts" },
  "firewall.add_entries": { label: "Open the firewall for answers", tab: "settings", section: "firewall" },
  "firewall.granularity": { label: "Who an entry covers", tab: "settings", section: "firewall" },
  "firewall.grace_s": { label: "Grace after an answer expires", tab: "settings", section: "firewall" },
  "firewall.on_full": { label: "When the firewall set is full", tab: "settings", section: "firewall" },
  "firewall.confirm_before_answer": { label: "Confirm the firewall before answering", tab: "settings", section: "firewall" },
  "ttl.min": { label: "Shortest answer lifetime", tab: "settings", section: "answers" },
  "ttl.max": { label: "Longest answer lifetime", tab: "settings", section: "answers" },
  response_checks: { label: "Answer checks", tab: "settings", section: "answers" },
  private_reverse: { label: "Reverse lookups of private addresses", tab: "settings", section: "answers" },
  forward_zones: { label: "Forward zones", tab: "settings", section: "answers" },
  admitted_sources: { label: "Admitted sources", tab: "settings", section: "sources" },
  "browser_list.enabled": { label: "Publish browser lists", tab: "settings", section: "browser" },
} satisfies Record<string, { label: string; tab: ProfileTab; section: string }>;

export type ProfileField = keyof typeof FIELDS;

const isField = (k: string): k is ProfileField => Object.hasOwn(FIELDS, k);

/** The first field of each object the profile holds: a problem core puts on the object shows there. */
const GROUP_FIRST: Record<string, ProfileField> = { block_response: "block_response.type", temporary_allows: "temporary_allows.self_service", firewall: "firewall.add_entries", ttl: "ttl.min", browser_list: "browser_list.enabled" };

/**
 * The rendered field a problem path belongs to: core names a list's entry (`block.2`,
 * `lookup_providers[0].provider`) or a whole object (`block_response`); the form shows it on the
 * list's field or the object's first. Null for a path no field holds.
 */
export function fieldOf(path: string): ProfileField | null {
  if (isField(path)) return path;
  const first = Object.hasOwn(GROUP_FIRST, path) ? GROUP_FIRST[path] : undefined;
  if (first) return first;
  let at = path;
  for (;;) {
    const cut = Math.max(at.lastIndexOf("."), at.lastIndexOf("["));
    if (cut <= 0) return null;
    at = at.slice(0, cut);
    if (isField(at)) return at;
    const g = Object.hasOwn(GROUP_FIRST, at) ? GROUP_FIRST[at] : undefined;
    if (g) return g;
  }
}

/** A value inside the profile, by its path. */
export function valueAt(v: ProfileValues, path: string): unknown {
  let cur: unknown = v;
  for (const k of path.split(".")) cur = cur !== null && typeof cur === "object" ? (cur as Record<string, unknown>)[k] : undefined;
  return cur;
}

/** The fields whose value differs between two versions of the profile. */
export function changedFields(a: ProfileValues, b: ProfileValues): ProfileField[] {
  return (Object.keys(FIELDS) as ProfileField[]).filter((f) => !deepEqual(valueAt(a, f), valueAt(b, f)));
}

// ---------------------------------------------------------------------------------------------
// Provenance (DESIGN §6.3): one function, so no field decides it for itself.

const seconds = (n: number) => `${formatNumber(n)} ${n === 1 ? "second" : "seconds"}`;
const onOff = (b: boolean) => (b ? "On" : "Off");

/** A field's default in words, for "Default would be …". */
const SAY: Record<string, (def: never) => string> = {
  query_log: (d: string) => label(QUERY_LOG, d),
  before_answer_budget_ms: (d: number) => `${formatNumber(d)} ms`,
  "block_response.type": (d: string) => label(BLOCK_RESPONSE, d),
  "block_response.ttl": (d: number) => seconds(d),
  "temporary_allows.self_service": (d: boolean) => d ? "Self-service" : "Off",
  "temporary_allows.ips": (d: boolean) => onOff(d),
  "temporary_allows.max_duration": (d: string) => durationWords(d),
  "temporary_allows.max_active": (d: number) => formatNumber(d),
  "temporary_allows.rate_per_hour": (d: number) => formatNumber(d),
  "traffic_alerts.feed_categories": (d: string[]) => (d.length ? d.map((c) => label(CATEGORY, c)).join(", ") : "none"),
  "traffic_alerts.lookup_providers": () => "every security lookup provider",
  "firewall.add_entries": (d: boolean) => onOff(d),
  "firewall.granularity": (d: string) => label(FW_GRANULARITY, d),
  "firewall.grace_s": (d: number) => seconds(d),
  "firewall.on_full": (d: string) => label(FW_ON_FULL, d),
  "firewall.confirm_before_answer": (d: boolean) => label(FW_CONFIRM, String(d)),
  "ttl.min": (d: number) => seconds(d),
  "ttl.max": (d: number) => seconds(d),
  response_checks: (d: string) => label(RESPONSE_CHECKS, d),
  private_reverse: (d: string) => label(PRIVATE_REVERSE, d),
  "browser_list.enabled": (d: boolean) => onOff(d),
};

/** The built-in networks' names, for a reference read without the networks at hand. */
const BUILT_IN_NAMES: Record<string, string> = { everyone: "Everyone", private: "Private networks", "this-machine": "This machine" };

/** A reference in words: a built-in network by its name, another network by its id, a client entry as such. */
export function refWords(r: SourceRef): string {
  if (isClientRef(r)) return `client ${escapeControl(r.client)}`;
  const builtIn = Object.hasOwn(BUILT_IN_NAMES, r.network) ? BUILT_IN_NAMES[r.network] : undefined;
  return builtIn ?? escapeControl(r.network);
}

/** A duration as core writes it (`1d`, `90m`), in words. */
export function durationWords(d: string | null | undefined): string {
  const m = /^(\d+)([smhd])$/.exec(d ?? "");
  if (!m) return d ?? "—";
  const n = Number(m[1]);
  const unit = { s: "second", m: "minute", h: "hour", d: "day" }[m[2] as "s" | "m" | "h" | "d"];
  return `${formatNumber(n)} ${unit}${n === 1 ? "" : "s"}`;
}

/**
 * Where a field's value comes from, for `SettingField` (#71): Set here when the profile's intent
 * sets it (core's `stored`, kept in `$overrides`), with what Reset brings back, even when that
 * equals the inherited value; Default otherwise. Identity and relationships (the upstream group,
 * the bundles, the admitted sources) have no provenance: undefined, and the field shows no tag.
 * `inherited` is what the profile inherits (core's `inherited`).
 */
export function provenanceOf(path: string, v: ProfileValues, inherited: ProfileValues = INHERITED_DEFAULTS): Provenance | undefined {
  const say = SAY[path];
  if (!say || overrideKey(path) === null) return undefined;
  if (!isSet(path, v)) return { source: "default" };
  return { source: "override", inherited: (say as (def: unknown) => string)(valueAt(inherited, path)) };
}

/** What a new profile inherits: the release's defaults, as core's document states them. */
const INHERITED_DEFAULTS = valuesOf(undefined);

/** The value Reset writes back: what the profile inherits (the release's default). */
export function defaultOf(path: string, inherited: ProfileValues = INHERITED_DEFAULTS): unknown {
  const v = valueAt(inherited, path);
  return v === undefined ? schemaDefault(PROFILE_SCHEMA, path) : structuredClone(v);
}

/** A setting's value in words, for a collapsed section's "Changed from default" list. */
export function valueWords(path: string, v: ProfileValues): string {
  const value = valueAt(v, path);
  const say = SAY[path];
  if (path === "traffic_alerts.lookup_providers") return value === null ? "every security lookup provider" : (value as string[]).length ? (value as string[]).map(escapeControl).join(", ") : "none";
  if (path === "forward_zones") return (value as string[]).length ? (value as string[]).map(escapeControl).join(", ") : "no forward zone";
  if (path === "admitted_sources") return (value as SourceRef[]).length ? (value as SourceRef[]).map(refWords).join(", ") : "no one";
  if (value === null || value === undefined) return "—";
  if (say) return say(value as never);
  return typeof value === "string" || typeof value === "number" || typeof value === "boolean" ? String(value) : JSON.stringify(value);
}

// ---------------------------------------------------------------------------------------------
// Checks (apps/picket-core/src/config/validate.rs)

export interface CheckContext {
  /** True for a profile being created: its id is checked. */
  creating: boolean;
  existingIds: string[];
}

const wholeIn = (n: unknown, min: number, max: number) => typeof n === "number" && Number.isInteger(n) && n >= min && n <= max;
const isV4 = (s: string) => /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(s) && s.split(".").every((p) => Number(p) <= 255);
const isV6 = (s: string) => s.includes(":") && /^[0-9a-f:.]+$/i.test(s) && s.split("::").length <= 2;
const whole = (min: number, max: number, problem: string): Limit => ({ ok: (x) => wholeIn(x, min, max), problem });
/** An address core reads as optional: none, or a well-formed one. */
const address = (is: (s: string) => boolean, problem: string): Limit => ({ ok: (x) => x === null || x === "" || (typeof x === "string" && is(x)), problem });

interface Limit {
  /** Whether core would read the value and accept it (config/validate.rs). */
  ok: (value: unknown) => boolean;
  problem: string;
}

/**
 * The values core parses or range-checks on every save, whether or not the profile's other
 * choices make them matter, with what the form says of a bad one. One table for the form's
 * checks (the fields it shows) and for what a save sends in place of a bad one it does not show
 * (`soundValues`).
 */
const LIMITS: Record<string, Limit> = {
  before_answer_budget_ms: whole(1, 10_000, "A whole number of milliseconds from 1 to 10,000."),
  "block_response.ipv4": address(isV4, "Not an IPv4 address. Write it as 192.168.1.2."),
  "block_response.ipv6": address(isV6, "Not an IPv6 address. Write it as fd00::2."),
  "block_response.ttl": whole(0, 86_400, "A whole number of seconds from 0 to 86,400 (one day)."),
  "temporary_allows.max_duration": {
    ok: (x) => {
      const d = typeof x === "string" ? parseDuration(x) : null;
      return d !== null && d >= 60 && d <= 24 * 86_400;
    },
    problem: "From 1 minute to 24 days.",
  },
  "temporary_allows.max_active": whole(0, 10_000, "A whole number from 0 to 10,000."),
  "temporary_allows.rate_per_hour": whole(0, 10_000, "A whole number from 0 to 10,000."),
  "firewall.grace_s": whole(0, 86_400, "A whole number of seconds from 0 to 86,400 (one day)."),
  "ttl.min": whole(0, 604_800, "A whole number of seconds from 0 to 604,800 (one week)."),
  "ttl.max": whole(0, 604_800, "A whole number of seconds from 0 to 604,800 (one week)."),
};

/**
 * Why the form shows no control for a field with the profile's other choices as they are, in
 * words that say which choice shows it; null when it shows one. The one rule the form's sections
 * render by, its checks run by, and a problem's place is decided by: a problem with a field that
 * is not shown is said at the top of the form, by the field's name, with this reason.
 */
export function hiddenWhy(path: string, v: ProfileValues): string | null {
  switch (path) {
    case "before_answer_budget_ms":
      return v.lookup_providers.some((a) => a.timing === "before_answer") ? null : `not shown while no lookup provider is asked ${LOOKUP_TIMING.before_answer.label.toLowerCase()}`;
    case "block_response.ipv4":
    case "block_response.ipv6":
      return v.block_response.type === "custom_ip" ? null : `not shown while ${FIELDS["block_response.type"].label} is not ${label(BLOCK_RESPONSE, "custom_ip")}`;
    case "temporary_allows.ips":
    case "temporary_allows.max_duration":
    case "temporary_allows.max_active":
    case "temporary_allows.rate_per_hour":
      return v.temporary_allows.self_service ? null : `not shown while ${FIELDS["temporary_allows.self_service"].label} is not Self-service`;
    case "firewall.granularity":
    case "firewall.grace_s":
    case "firewall.on_full":
    case "firewall.confirm_before_answer":
      return v.firewall.add_entries ? null : `not shown while ${FIELDS["firewall.add_entries"].label} is off`;
    default:
      return null;
  }
}

function withValue(v: ProfileValues, path: string, value: unknown): ProfileValues {
  const at = path.indexOf(".");
  if (at < 0) return { ...v, [path]: value };
  const top = path.slice(0, at) as keyof ProfileValues;
  return { ...v, [top]: { ...(v[top] as object), [path.slice(at + 1)]: value } };
}

/**
 * The values with every limit core checks in a state it accepts: one that is empty or out of
 * range is replaced by the saved profile's, or by core's default where that is no better (a new
 * profile). The form's checks have already refused a bad value in a field it shows, so what this
 * replaces is in a field that is not shown. Confirming the firewall needs answers that open it:
 * with those off the setting is not shown and core refuses it, so it is sent off.
 */
export function soundValues(v: ProfileValues, saved?: Partial<ProfileDef>): ProfileValues {
  let out = v;
  if (!out.firewall.add_entries && out.firewall.confirm_before_answer) out = withValue(out, "firewall.confirm_before_answer", false);
  let savedValues: ProfileValues | undefined;
  let defaults: ProfileValues | undefined;
  for (const [path, limit] of Object.entries(LIMITS)) {
    if (limit.ok(valueAt(out, path))) continue;
    savedValues ??= valuesOf(saved);
    const kept = valueAt(savedValues, path);
    out = withValue(out, path, limit.ok(kept) ? kept : valueAt((defaults ??= valuesOf(undefined)), path));
  }
  return out;
}

/** The form's own checks, by field path: the ones core makes that need no other object. */
export function validateProfile(v: ProfileValues, ctx: CheckContext): Record<string, string> {
  const out: Record<string, string> = {};
  const name = v.name.trim();
  if (name === "") out.name = "Give the profile a name.";
  else if (name.length > 128) out.name = "A name has at most 128 characters.";
  if (ctx.creating) {
    if (v.id === "") out.id = "Give the profile an id: it is part of its DoH URL and DoT name, and never changes.";
    else if (!isProfileId(v.id)) out.id = "An id is a DNS label: lowercase letters, digits and hyphens, at most 63, no hyphen at either end, and not ending in -all.";
    else if (ctx.existingIds.includes(v.id)) out.id = "Another profile has this id.";
  }
  const twice = (list: string[]) => list.find((b, i) => list.indexOf(b) !== i);
  for (const f of ["block", "allow", "trial_bundles"] as const) {
    const d = twice(v[f]);
    if (d) out[f] = `${escapeControl(d)} is listed twice.`;
  }
  const both = v.trial_bundles.find((b) => v.block.includes(b));
  if (both && !out.trial_bundles) out.trial_bundles = `${escapeControl(both)} is also in the block list: enforce it or keep it on trial, not both.`;
  const dup = v.lookup_providers.map((a) => a.provider).find((p, i, all) => all.indexOf(p) !== i);
  if (dup) out.lookup_providers = `${escapeControl(dup)} is attached twice.`;
  else if (v.lookup_providers.some((a) => a.provider === "")) out.lookup_providers = "Choose a lookup provider for each attachment, or remove it.";
  // A limit is checked here where the form shows its field, so the problem can be seen and put
  // right; one in a field that is not shown is not a problem to report (nobody could act on it):
  // a save sends a sound value in its place (`bodyOf`).
  const limit = (path: string) => {
    const entry = LIMITS[path];
    if (entry && hiddenWhy(path, v) === null && !entry.ok(valueAt(v, path))) out[path] = entry.problem;
  };
  limit("before_answer_budget_ms");
  if (v.upstream_group === "") out.upstream_group = "Choose the upstream group that resolves this profile's queries.";
  if (hiddenWhy("block_response.ipv4", v) === null && !v.block_response.ipv4 && !v.block_response.ipv6) out["block_response.ipv4"] = "A custom address needs an IPv4 address, an IPv6 address, or both.";
  for (const path of ["block_response.ipv4", "block_response.ipv6", "block_response.ttl", "temporary_allows.max_duration", "temporary_allows.max_active", "temporary_allows.rate_per_hour", "firewall.grace_s", "ttl.min", "ttl.max"]) limit(path);
  if (!out["ttl.max"] && typeof v.ttl.min === "number" && typeof v.ttl.max === "number" && wholeIn(v.ttl.min, 0, 604_800) && v.ttl.min > v.ttl.max) out["ttl.max"] = "The longest lifetime cannot be shorter than the shortest.";
  return out;
}

/** What core would warn about, said beside the setting before saving. */
export function profileWarnings(v: ProfileValues): Record<string, string> {
  const out: Record<string, string> = {};
  if (v.admitted_sources.length === 0) out.sources = "No source is admitted: this profile answers no one.";
  if (v.block_response.type === "custom_ip" && v.firewall.add_entries)
    out.blocked = "Blocked answers open no firewall entry. Where an edge's firewall enforces, devices reach the block page's host only if it is on their own subnet or in the edge's static allow list.";
  else if ((v.block_response.ttl ?? 0) > 890) out.blocked = "Edges hold a blocked reply for at most 890 seconds: a longer lifetime is cut to that.";
  // An entry is confirmed until the answer's lifetime plus the grace. A device asks again as the
  // lifetime runs out, for an answer it may keep up to the longest lifetime: the entry covers
  // that only with a grace at least as long (core warns with the same rule).
  if (v.firewall.add_entries && v.firewall.confirm_before_answer && v.firewall.grace_s !== null && v.ttl.max !== null && v.firewall.grace_s < v.ttl.max)
    out.firewall = `With a grace shorter than the longest answer lifetime (${formatNumber(v.ttl.max)} seconds), a device asking again as its answer runs out waits for the firewall to be confirmed anew, and its query fails when that takes too long. A grace of ${formatNumber(v.ttl.max)} seconds or more avoids the wait.`;
  return out;
}

// ---------------------------------------------------------------------------------------------
// The trial list and the block list

type Lists = Pick<ProfileValues, "block" | "trial_bundles">;

/**
 * Enforce (core.md §12): the bundle leaves the trial list and joins the end of the block list.
 * Null when it is not on trial (any more). The one transform both ways of enforcing use: the
 * staged row on a profile's Protection tab and the trial page's action.
 */
export function enforceTrial<T extends { block?: string[]; trial_bundles?: string[] }>(p: T, bundle: string): T | null {
  if (!(p.trial_bundles ?? []).includes(bundle)) return null;
  return { ...p, trial_bundles: (p.trial_bundles ?? []).filter((b) => b !== bundle), block: [...(p.block ?? []).filter((b) => b !== bundle), bundle] };
}

/** Stops a trial: the bundle leaves the trial list. Null when it is not on trial. */
export function stopTrial<T extends { trial_bundles?: string[] }>(p: T, bundle: string): T | null {
  if (!(p.trial_bundles ?? []).includes(bundle)) return null;
  return { ...p, trial_bundles: (p.trial_bundles ?? []).filter((b) => b !== bundle) };
}

/** A list with the item at `from` moved one place up (−1) or down (+1); the same list when it cannot move. */
export function moved<T>(list: T[], from: number, step: -1 | 1): T[] {
  const to = from + step;
  if (from < 0 || from >= list.length || to < 0 || to >= list.length) return list;
  const first = Math.min(from, to);
  const second = Math.max(from, to);
  return [...list.slice(0, first), ...list.slice(second, second + 1), ...list.slice(first + 1, second), ...list.slice(first, first + 1), ...list.slice(second + 1)];
}

export interface BundleChoice {
  bundle: BundleDef;
  /** Why it cannot be chosen; null when it can. */
  blocked: string | null;
}

/** The lookup providers whose scope, or whose attachment's scope, names a bundle while they run before answering. */
function syncScopesNaming(bundle: string, v: Pick<ProfileValues, "lookup_providers">, providers: LookupProviderDef[]): string[] {
  return v.lookup_providers
    .filter((a) => a.timing === "before_answer")
    .filter((a) => {
      const scope = providers.find((p) => p.id === a.provider)?.scope;
      return a.include_bundles.includes(bundle) || a.exclude_bundles.includes(bundle) || (scope?.include_bundles ?? []).includes(bundle) || (scope?.exclude_bundles ?? []).includes(bundle);
    })
    .map((a) => a.provider);
}

/**
 * The bundles a trial can start with: block bundles that the profile does not already block with
 * or trial, and that no before-answering lookup of the profile has in its scope (core refuses
 * those: the edge would need the bundle for the scope, and a trial bundle is never sent to an
 * edge). The others are listed with the reason.
 */
export function trialChoices(v: Lists & Pick<ProfileValues, "lookup_providers">, bundles: BundleDef[], providers: LookupProviderDef[]): BundleChoice[] {
  return bundles
    .filter((b) => (b.purpose ?? "block") === "block" && !v.trial_bundles.includes(b.id ?? ""))
    .map((bundle) => {
      const id = bundle.id ?? "";
      const scopes = syncScopesNaming(id, v, providers);
      const blocked = v.block.includes(id)
        ? "already blocks for this profile"
        : scopes.length > 0
          ? `in the scope of the before-answering lookup ${scopes.map(escapeControl).join(", ")}`
          : null;
      return { bundle, blocked };
    });
}

// ---------------------------------------------------------------------------------------------
// Lookup scope (edge: dns/pipeline.rs; the same lists on core for after-answer lookups)

export interface EffectiveScope {
  /** A name in any of these bundles is not sent. */
  skips: string[];
  /** When not empty, a name is sent only if it is in one bundle of each list. */
  onlyIn: string[][];
  qtypes: string[];
}

/** Which names an attached lookup provider is asked about: the provider's scope and the attachment's, together. */
export function effectiveScope(a: Attachment, provider: LookupProviderDef | undefined): EffectiveScope | null {
  if (!provider) return null;
  const s = provider.scope;
  return {
    skips: [...new Set([...(s?.exclude_bundles ?? []), ...a.exclude_bundles])],
    onlyIn: [s?.include_bundles ?? [], a.include_bundles].filter((l) => l.length > 0),
    qtypes: s?.qtypes ?? [],
  };
}

// ---------------------------------------------------------------------------------------------
// How devices reach a profile

/** The host clients use for a listener: its managed TLS name, else its first address. */
function listenerHost(l: ListenerDef): string | null {
  if (l.tls?.managed) return l.tls.managed;
  const ip = l.ips?.[0] ?? l.bind?.replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
  if (!ip || ip === "::" || ip === "0.0.0.0") return null;
  return ip.includes(":") ? `[${ip}]` : ip;
}

function port(bind: string | undefined): string | null {
  const m = /:(\d+)$/.exec(bind ?? "");
  return m?.[1] ?? null;
}

export interface ProfileEndpoint {
  kind: "doh" | "dot";
  value: string;
  listener: string;
}

/** DoH URLs (`/dns-query/<profile id>`) and DoT names (`<profile id>.<tls name>`) of the listeners assigned to an edge. */
export function profileEndpoints(profileId: string, listeners: ListenerDef[]): ProfileEndpoint[] {
  const out: ProfileEndpoint[] = [];
  for (const l of listeners) {
    if (!(l.edges ?? []).length) continue;
    const host = listenerHost(l);
    if (!host) continue;
    if (l.proto === "doh") {
      const p = port(l.bind);
      out.push({ kind: "doh", value: `https://${host}${p && p !== "443" ? `:${p}` : ""}/dns-query/${profileId}`, listener: l.name || l.id || "" });
    } else if (l.proto === "dot" && l.tls?.managed) {
      out.push({ kind: "dot", value: `${profileId}.${l.tls.managed}`, listener: l.name || l.id || "" });
    }
  }
  return out;
}

export interface Reach {
  /** It is the default profile: every device no client entry gives another profile gets it. */
  isDefault: boolean;
  /** The client entries that assign it. */
  entries: ClientDef[];
  /** The seen devices that get it through a client entry or the default. Never those that select it by an endpoint. */
  devices: SeenDevice[];
  /** The devices that chose it by a listener endpoint in the last 24 h, as core counts them; null when not read. */
  endpoint?: { devices: number; complete: boolean } | null;
}

/** Who gets a profile by the configuration as it is: the client list and the default. */
export function reachOf(profileId: string, clients: ClientDef[], devices: SeenDevice[], defaultProfile: string | null | undefined): Reach {
  return {
    isDefault: defaultProfile === profileId,
    entries: clients.filter((c) => c.profile === profileId),
    devices: devicesUsingProfile(profileId, devices),
  };
}

const count = (n: number, one: string, many = `${one}s`) => `${formatNumber(n)} ${n === 1 ? one : many}`;

/** A profile's reach in one sentence, for a table cell or an impact note. */
export function reachWords(r: Reach): string {
  const parts = [r.isDefault && "the default profile", r.entries.length > 0 && count(r.entries.length, "client entry", "client entries")].filter(Boolean);
  const how = parts.length ? parts.join(" and ") : "no client entry, and not the default";
  return `${how.charAt(0).toUpperCase()}${how.slice(1)}: ${count(r.devices.length, "seen device")}`;
}

// ---------------------------------------------------------------------------------------------
// What a staged change does (DESIGN §6.9)

/**
 * The staged changes to a profile as sentences. The wording stays the same while a list is only
 * being reordered further, so a screen reader hears each change once.
 */
export function changeLines(saved: ProfileValues, draft: ProfileValues): string[] {
  const out: string[] = [];
  const names = (ids: string[]) => ids.map(escapeControl).join(", ");
  const added = (a: string[], b: string[]) => b.filter((x) => !a.includes(x));
  const enforced = added(saved.block, draft.block).filter((b) => saved.trial_bundles.includes(b));
  const startsBlocking = added(saved.block, draft.block).filter((b) => !enforced.includes(b));
  const stopsBlocking = added(draft.block, saved.block);
  const trialStarts = added(saved.trial_bundles, draft.trial_bundles);
  const trialStops = added(draft.trial_bundles, saved.trial_bundles).filter((b) => !enforced.includes(b));
  if (enforced.length) out.push(`${names(enforced)}: from trial to enforcing. Names it matches are blocked for every device that gets this profile.`);
  if (startsBlocking.length) out.push(`Starts blocking with ${names(startsBlocking)}, with no trial first.`);
  if (stopsBlocking.length) out.push(`Stops blocking with ${names(stopsBlocking)}: names only it matched are answered again.`);
  if (trialStarts.length) out.push(`Starts a trial of ${names(trialStarts)}: core counts what it would have blocked from then on. No reply changes.`);
  if (trialStops.length) out.push(`Stops the trial of ${names(trialStops)}. No reply changes; its results stay until the query log's retention removes them.`);
  const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));
  if (sameSet(saved.block, draft.block) && !deepEqual(saved.block, draft.block))
    out.push("Block bundles are checked in a new order. The first that blocks or rewrites a name decides the reply, so this matters only for names several of them match.");
  const allowAdded = added(saved.allow, draft.allow);
  const allowRemoved = added(draft.allow, saved.allow);
  if (allowAdded.length) out.push(`Starts allowing with ${names(allowAdded)}: names it matches are answered even when a block bundle lists them.`);
  if (allowRemoved.length) out.push(`Stops allowing with ${names(allowRemoved)}: names it let through can be blocked again.`);
  if (sameSet(saved.allow, draft.allow) && !deepEqual(saved.allow, draft.allow)) out.push("Allow bundles are checked in a new order. Any of them that matches allows the name, so no reply changes.");
  const timing = (v: ProfileValues) => new Map(v.lookup_providers.map((a) => [a.provider, a]));
  const was = timing(saved);
  const now = timing(draft);
  for (const [id, a] of now) {
    const before = was.get(id);
    if (!before) out.push(a.timing === "before_answer" ? `Asks ${escapeControl(id)} before answering: it can block.` : `Asks ${escapeControl(id)} after answering: it can raise an alert, not block.`);
    else if (before.timing !== a.timing) out.push(a.timing === "before_answer" ? `${escapeControl(id)} moves to before answering: from observing to enforcing.` : `${escapeControl(id)} moves to after answering: it stops blocking and only observes.`);
    else if (!deepEqual(before, a)) out.push(`${escapeControl(id)} is asked about a different set of names.`);
  }
  for (const id of was.keys()) if (!now.has(id)) out.push(`Stops asking ${escapeControl(id)}.`);
  const order = (v: ProfileValues) => v.lookup_providers.map((a) => a.provider);
  if (sameSet(order(saved), order(draft)) && !deepEqual(order(saved), order(draft))) out.push(`Lookup providers are asked in a new order: ${order(draft).map((id) => escapeControl(id)).join(", ")}.`);
  if (saved.query_log !== draft.query_log) out.push(`Query log goes from ${label(QUERY_LOG, saved.query_log)} to ${label(QUERY_LOG, draft.query_log)}: this decides which of this profile's queries the query log, device views, traffic alerts and trials can see from now on. Lookups and the check of rule updates take its queries either way.`);
  if (saved.upstream_group !== draft.upstream_group) out.push(`Queries are resolved by the upstream group ${escapeControl(draft.upstream_group)} instead of ${escapeControl(saved.upstream_group)}.`);
  const covered = new Set(["name", "id", "block", "allow", "trial_bundles", "lookup_providers", "query_log", "upstream_group"]);
  const rest = changedFields(saved, draft).filter((f) => !covered.has(f));
  if (rest.length) out.push(`Changes ${rest.map((f) => FIELDS[f].label.toLowerCase()).join(", ")}.`);
  if (saved.name.trim() !== draft.name.trim() && saved.name !== "") out.push("The name changes. The id, and with it the DoH URL and DoT name, stays.");
  return out;
}

// ---------------------------------------------------------------------------------------------
// Trials: what the figures cover (apps/picket-core/src/logs/query.rs `trial_results`, logs/trial.rs)

/**
 * The limits core's trial results are cut at. Until core reports completeness itself (API-NEEDS
 * A-19), the total and the lists' lengths are the only signals, read by how core collects
 * (`trial_results`): it reads at most `perHour` matches of each hour of the query log. Of those it
 * counts per name for the first `names` different names, and a match of a further name is in the
 * total and under no name and no device. It counts per device for the first `devices` different
 * devices. It answers with the `rows` names and the `rows` devices that have the most. So a list
 * shorter than `rows` holds everything core collected, and the limit on different names or
 * devices can have been reached only where the list is full.
 */
export const TRIAL_CAPS = { perHour: 200_000, names: 10_000, devices: 5_000, rows: 100 } as const;

const TRIAL_UNREAD = `With ${formatNumber(TRIAL_CAPS.perHour)} matches or more, core may not have read them all: it reads at most ${formatNumber(TRIAL_CAPS.perHour)} per hour of the log.`;

/** The total as far as it can be trusted: exact below the per-hour read limit, else a lower bound. */
export function trialTotal(total: number): DataValue {
  if (total < TRIAL_CAPS.perHour) return { state: "ok", value: total };
  return { state: "partial", value: total, why: `Core reads at most ${formatNumber(TRIAL_CAPS.perHour)} matches per hour of the log, so with this many the real figure may be higher.` };
}

export interface TrialTable {
  /** Every row that exists is in the list, with its full count. */
  complete: boolean;
  /** What the list is, in a sentence. */
  note: string;
}

/** What the names table holds: all names, the 100 with the most, or an incomplete picture. */
export function trialNames(total: number, rows: number): TrialTable {
  if (total >= TRIAL_CAPS.perHour) return { complete: false, note: `${TRIAL_UNREAD} Names can be missing from this list and its counts can be too low.` };
  if (rows >= TRIAL_CAPS.rows) {
    const later = total > TRIAL_CAPS.names ? ` Core collects at most ${formatNumber(TRIAL_CAPS.names)} different names: with more matches than that, a name it met after those is missing however often it matched.` : "";
    return { complete: false, note: `The ${TRIAL_CAPS.rows} names with the most matches. There are ${TRIAL_CAPS.rows} or more.${later}` };
  }
  return { complete: true, note: `Every name it would have blocked in this time range: ${count(rows, "name")}.` };
}

/** What a row of the devices table is: core keys a match by the record's device, else by its source address (`coalesce(device, client_ip)`). */
export const TRIAL_DEVICE_ROWS =
  "A row is a device the edges identified, by its MAC address or its client entry. Queries they could not tie to a device are listed under the source address they came from, each address as a device of its own.";

/**
 * What the devices table holds, given the names table's length too (a match core left out for
 * its name is under no device either). A count of devices is stated only when the list is whole.
 * Every match has a row, since every record carries a source address: only a match whose record
 * has neither is in the total and in no row.
 */
export function trialDevices(total: number, rows: number, nameRows: number): TrialTable {
  const unknown = "How many devices are affected is not known.";
  if (total >= TRIAL_CAPS.perHour) return { complete: false, note: `${TRIAL_UNREAD} Devices can be missing from this list and its counts can be too low. ${unknown} ${TRIAL_DEVICE_ROWS}` };
  if (nameRows >= TRIAL_CAPS.rows && total > TRIAL_CAPS.names)
    return {
      complete: false,
      note: `Core collects at most ${formatNumber(TRIAL_CAPS.names)} different names, and with this many matches it may have met more: a match of a further name is counted under no device, so devices can be missing from this list and its counts can be too low. ${unknown} ${TRIAL_DEVICE_ROWS}`,
    };
  if (rows >= TRIAL_CAPS.rows) {
    const later = total > TRIAL_CAPS.devices ? ` Core collects at most ${formatNumber(TRIAL_CAPS.devices)} different devices: with more matches than that, one it met after those is missing however often it matched.` : "";
    return { complete: false, note: `The ${TRIAL_CAPS.rows} devices with the most matches. There are ${TRIAL_CAPS.rows} or more.${later} ${TRIAL_DEVICE_ROWS}` };
  }
  if (rows === 0) return { complete: true, note: total > 0 ? "The matching records carry no device and no source address, so no device is listed." : "No device would have been affected in this time range." };
  return { complete: true, note: `${count(rows, "device")} would have been affected in this time range. ${TRIAL_DEVICE_ROWS}` };
}

/** What a trial can see of a profile's queries now, by its query log setting (#128). */
export function trialCoverage(query_log: string): { tone: "ok" | "attention" | "critical"; text: string } {
  if (query_log === "all") return { tone: "ok", text: "This profile now logs all queries, so every query it answers from now on is checked." };
  if (query_log === "blocked_and_problems")
    return {
      tone: "attention",
      text: "This profile now logs only blocked and problem queries. Ordinary allowed queries, the ones a trial is about, are not logged, so the trial sees almost nothing. Set Query log to All queries to get a usable result.",
    };
  return { tone: "critical", text: "This profile now logs no queries, so the trial gets no new records and its figures stay empty. Set Query log to All queries to run a trial." };
}

/** What a trial checks and what it leaves out, in the UI's words (logs/trial.rs). */
export const TRIAL_FACTS = [
  "A trial changes no reply. Core checks each query the profile logs against the bundle and counts the ones it would have blocked.",
  "Queries that were already blocked, or that an allow bundle or a temporary allow let through, are not checked: enforcing would not change them.",
  "Each query is checked once, against the trial list as it stood then. A trial does not look back at queries from before it started.",
  "Results follow the query log by a short delay, and are kept as long as the query log is.",
  "It is an estimate: the bundle is checked by itself, so a name the profile's answer checks would still let through is counted too, and before-answering lookups are taken from the logged verdicts.",
];

/** Core's own limit sentences this UI already says in its words (trial-results `limits`). Others are shown as core words them. */
const KNOWN_LIMITS = [/^Query log is /, /^Results arrive after ingest/, /^The ladder isn't replayed/];
export const unknownLimits = (limits: string[]) => limits.filter((l) => !KNOWN_LIMITS.some((k) => k.test(l)));

export type TrialStart =
  /** The journal row that put the bundle on trial. */
  | { known: true; at: string }
  /** Not among the changes read (the journal has no filter by object: API-NEEDS). */
  | { known: false; read: number; complete: boolean };

/**
 * When the bundle went on trial in the profile, from the configuration journal's newest rows
 * (newest first). The journal is read without a filter, so a start older than the rows read is
 * not known.
 */
export function trialStart(changes: ConfigChange[], profileId: string, bundle: string, complete: boolean): TrialStart {
  for (const c of changes) {
    if (c.entity !== "profile" || c.entity_id !== profileId) continue;
    const diff = c.diff as { op?: string; after?: { trial_bundles?: unknown }; changes?: { trial_bundles?: { before?: unknown; after?: unknown } } } | null;
    const has = (v: unknown) => Array.isArray(v) && v.includes(bundle);
    if (diff?.op === "create" && has(diff.after?.trial_bundles)) return { known: true, at: c.at };
    const t = diff?.op === "update" ? diff.changes?.trial_bundles : undefined;
    if (!t) continue;
    if (has(t.after) && !has(t.before)) return { known: true, at: c.at };
    // It left the list here, so the trial running now began later than this row: the journal contradicts itself.
    if (!has(t.after)) break;
  }
  return { known: false, read: changes.length, complete };
}

/** Whether a trial has anything to check against: a bundle with no built version leaves every record waiting. */
export function awaitingFirstBuild(bundle: string, statuses: BundleStatus[] | undefined): boolean | null {
  if (!statuses) return null;
  const s = statuses.find((x) => x.bundle === bundle);
  if (!s) return null;
  return s.head === null || s.head === undefined;
}
