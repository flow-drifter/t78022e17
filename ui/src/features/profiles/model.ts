import type { BundleDef, LookupProviderDef, ProfileDef, ResolvedView } from "@/api/types";
import { parseCoreDuration } from "@/lib/duration";
import { formatNumber } from "@/lib/format";
import { isDnsLabel, isProfileId, profileIdFromName } from "@/lib/ids";
import { deepEqual } from "@/lib/merge";
import { schemaDefault } from "@/lib/provenance";
import { BLOCK_RESPONSE, CATEGORY, LOOKUP_TIMING, PRIVATE_REVERSE, PROFILE_COLOUR, QUERY_LOG, RESPONSE_CHECKS, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { at as valueAt, put } from "@/features/lists/inherit";
import { isIpv4Address, isIpv6Address } from "@/features/network/addresses";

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
  dns_name: string;
  colour: ProfileColour;
  upstream_group: string;
  query_log: string;
  block: string[];
  allow: string[];
  trial_bundles: string[];
  lookup_providers: Attachment[];
  /** Null while the number field is empty. */
  before_answer_budget_ms: number | null;
  block_response: { type: string; ttl: number | null; ipv4: string | null; ipv6: string | null };
  temporary_allows: { self_service: boolean; ips: boolean; max_duration: string | null };
  traffic_alerts: { feed_categories: string[]; lookup_providers: string[] | null };
  forward_zones: string[];
  private_reverse: string;
  response_checks: string;
  ttl: { min: number | null; max: number | null };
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
export const PROFILE_MANAGED = ["id", "name", "dns_name", "colour", "allow", "block", "upstream_group", "forward_zones", "lookup_providers", "trial_bundles"] as const;

/** A profile's intent as "Save mine over it" merges it (features/lists/inherit.ts `mergeIntents`). */
export const PROFILE_LAYERS = {
  managed: [...PROFILE_MANAGED, "system"],
  sent: PROFILE_MANAGED,
  together: ["block", "trial_bundles", "lookup_providers"],
  leaves: ["block_response", "ttl"],
} as const;

/** A stored intent without `system`, which core sets and a save never sends. */
export function withoutSystem(v: unknown): unknown {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return v;
  return Object.fromEntries(Object.entries(v).filter(([k]) => k !== "system"));
}

/** A setting both sides changed, in words: what saving the draft's value replaces. */
export function replacedLine(path: string, mine: ProfileValues, theirs: ProfileValues): string {
  const leaf = Object.hasOwn(LEAF, path) ? LEAF[path as keyof typeof LEAF] : undefined;
  const f = fieldOf(path);
  const label = leaf?.label ?? (f ? FIELDS[f].label : path);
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

/** What a profile inherits (core's `inherited`, or the release's defaults for a new one), as the form holds it. */
export function inheritedValues(view: Pick<ResolvedView, "inherited"> | undefined): ProfileValues {
  return valuesOf((view?.inherited as Partial<ProfileDef> | undefined) ?? undefined);
}

const DEFAULTS = schemaDefault(PROFILE_SCHEMA) as Required<ProfileDef>;

/** The profile's values with core's defaults where it sets none, and the paths it sets here (`$overrides`). */
export function valuesOf(p: Partial<ProfileDef> | undefined, overrides: readonly string[] = []): ProfileValues {
  const d = DEFAULTS;
  const br = { ...d.block_response, ...p?.block_response };
  const by = { ...d.temporary_allows, ...p?.temporary_allows };
  const ttl = { ...d.ttl, ...p?.ttl };
  const alertProviders = p?.traffic_alerts?.lookup_providers;
  return {
    id: p?.id ?? "",
    name: p?.name ?? "",
    dns_name: p?.dns_name ?? p?.id ?? "",
    colour: p?.colour ?? COLOURS[0],
    upstream_group: p?.upstream_group ?? d.upstream_group,
    query_log: p?.query_log ?? d.query_log,
    block: [...(p?.block ?? [])],
    allow: [...(p?.allow ?? [])],
    trial_bundles: [...(p?.trial_bundles ?? [])],
    lookup_providers: (p?.lookup_providers ?? []).map((a) => ({ provider: a.provider ?? "", timing: a.timing ?? "before_answer", include_bundles: [...(a.include_bundles ?? [])], exclude_bundles: [...(a.exclude_bundles ?? [])] })),
    before_answer_budget_ms: p?.before_answer_budget_ms ?? d.before_answer_budget_ms,
    block_response: { type: br.type ?? "null_ip", ttl: br.ttl ?? 10, ipv4: br.ipv4 ?? null, ipv6: br.ipv6 ?? null },
    temporary_allows: { self_service: by.self_service ?? false, ips: by.ips ?? false, max_duration: by.max_duration ?? "1d" },
    traffic_alerts: {
      feed_categories: [...(p?.traffic_alerts?.feed_categories ?? d.traffic_alerts.feed_categories ?? ["security"])],
      lookup_providers: alertProviders === null || alertProviders === undefined ? null : [...alertProviders],
    },
    forward_zones: [...(p?.forward_zones ?? [])],
    private_reverse: p?.private_reverse ?? d.private_reverse,
    response_checks: p?.response_checks ?? d.response_checks,
    ttl: { min: ttl.min ?? 0, max: ttl.max ?? 300 },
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
  let body: Record<string, unknown> = {};
  for (const k of PROFILE_MANAGED) body[k] = k === "name" ? sent.name.trim() : sent[k];
  for (const path of sent.$overrides) {
    const value = valueAt(sent, path);
    if (value === undefined) continue;
    body = put(body, path, path === "block_response" ? blockResponseOf(sent.block_response) : value);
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

export type ProfileColour = NonNullable<ProfileDef["colour"]>;

export const COLOURS = Object.keys(PROFILE_COLOUR) as [ProfileColour, ...ProfileColour[]];

/** The colour a new profile starts with: the first that no other has, or that the fewest have. */
export function nextColour(profiles: readonly ProfileDef[]): ProfileColour {
  const used = (c: ProfileColour) => profiles.filter((p) => p.colour === c).length;
  return COLOURS.reduce((best, c) => (used(c) < used(best) ? c : best));
}

/** A copy to start a new profile from: everything but what identifies the original. Its intent comes with it (`overridesOf` the original's `stored`): what the original inherits, the copy inherits. */
export function copyOf(p: ProfileDef): Partial<ProfileDef> {
  const {
    id: _id,
    dns_name: _dnsName,
    system: _system,
    colour: _colour,
    trial_bundles: _trialBundles,
    ...rest
  } = p;
  const name = p.name ? `${p.name} copy` : "";
  const id = profileIdFromName(name);
  return { ...rest, name, id, dns_name: id };
}

// ---------------------------------------------------------------------------------------------
// Fields

/** Every field the form renders, by its path, with its label and where it lives. */
export const FIELDS = {
  name: { label: "Name", section: "basics" },
  id: { label: "Id", section: "basics" },
  dns_name: { label: "DNS name", section: "basics" },
  colour: { label: "Colour", section: "basics" },
  upstream_group: { label: "Upstream group", section: "basics" },
  query_log: { label: "Query log", section: "basics" },
  block: { label: "Block bundles", section: "block" },
  allow: { label: "Allow bundles", section: "allow" },
  trial_bundles: { label: "Bundles on trial", section: "trial" },
  lookup_providers: { label: "Lookup providers", section: "lookups" },
  before_answer_budget_ms: { label: "Lookup time budget", section: "lookups" },
  "block_response.type": { label: "Blocked reply", section: "blocked" },
  "block_response.ipv4": { label: "IPv4 address", section: "blocked" },
  "block_response.ipv6": { label: "IPv6 address", section: "blocked" },
  "block_response.ttl": { label: "Blocked reply lifetime", section: "blocked" },
  "temporary_allows.self_service": { label: "Temporary allows", section: "allows" },
  "temporary_allows.ips": { label: "Allow addresses too", section: "allows" },
  "temporary_allows.max_duration": { label: "Longest allow", section: "allows" },
  "traffic_alerts.feed_categories": { label: "Feed categories that alert", section: "alerts" },
  "traffic_alerts.lookup_providers": { label: "Lookup providers that alert", section: "alerts" },
  "ttl.min": { label: "Shortest answer lifetime", section: "answers" },
  "ttl.max": { label: "Longest answer lifetime", section: "answers" },
  response_checks: { label: "Answer checks", section: "answers" },
  private_reverse: { label: "Reverse lookups of private addresses", section: "answers" },
  forward_zones: { label: "Forward zones", section: "answers" },
} satisfies Record<string, { label: string; section: string }>;

export type ProfileField = keyof typeof FIELDS;

const isField = (k: string): k is ProfileField => Object.hasOwn(FIELDS, k);

/** The first field of each object the profile holds: a problem core puts on the object shows there. */
const GROUP_FIRST: Record<string, ProfileField> = { block_response: "block_response.type", temporary_allows: "temporary_allows.self_service", ttl: "ttl.min" };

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

// ---------------------------------------------------------------------------------------------
// Values in words, and what a profile inherits.

const seconds = (n: number) => `${formatNumber(n)} ${n === 1 ? "second" : "seconds"}`;
const onOff = (b: boolean) => (b ? "On" : "Off");

/** A field's default in words, for "Default would be …". */
const SAY: Record<string, (def: never) => string> = {
  colour: (d: string) => label(PROFILE_COLOUR, d),
  query_log: (d: string) => label(QUERY_LOG, d),
  before_answer_budget_ms: (d: number) => `${formatNumber(d)} ms`,
  "block_response.type": (d: string) => label(BLOCK_RESPONSE, d),
  "block_response.ttl": (d: number) => seconds(d),
  "temporary_allows.self_service": (d: boolean) => d ? "Self-service" : "Off",
  "temporary_allows.ips": (d: boolean) => onOff(d),
  "temporary_allows.max_duration": (d: string) => durationWords(d),
  "traffic_alerts.feed_categories": (d: string[]) => (d.length ? d.map((c) => label(CATEGORY, c)).join(", ") : "none"),
  "traffic_alerts.lookup_providers": () => "every security lookup provider",
  "ttl.min": (d: number) => seconds(d),
  "ttl.max": (d: number) => seconds(d),
  response_checks: (d: string) => label(RESPONSE_CHECKS, d),
  private_reverse: (d: string) => label(PRIVATE_REVERSE, d),
};

/** A duration as core writes it (`1d`, `90m`), in words. */
export function durationWords(d: string | null | undefined): string {
  const m = /^(\d+)([smhd])$/.exec(d ?? "");
  if (!m) return d ?? "—";
  const n = Number(m[1]);
  const unit = { s: "second", m: "minute", h: "hour", d: "day" }[m[2] as "s" | "m" | "h" | "d"];
  return `${formatNumber(n)} ${unit}${n === 1 ? "" : "s"}`;
}

/** What a new profile inherits: the release's defaults, as core's document states them. */
const INHERITED_DEFAULTS = valuesOf(undefined);

/** The values with the overrides at these paths taken out: what the profile inherits there (a blocked reply or the TTL range whole). */
export function inheritIn(v: ProfileValues, paths: readonly string[], inherited: ProfileValues): ProfileValues {
  let next = v;
  for (const path of paths) {
    const key = overrideKey(path) ?? path;
    const at = key.indexOf(".");
    const back = defaultOf(key, inherited);
    const top = (at < 0 ? key : key.slice(0, at)) as keyof ProfileValues;
    next = withOverride({ ...next, [top]: at < 0 ? back : { ...(next[top] as object), [key.slice(at + 1)]: back } }, key, false);
  }
  return next;
}

/** The objects a profile overrides whole, by name, and their value in words. */
const LEAF: Record<(typeof PROFILE_LEAVES)[number], { label: string; say: (v: ProfileValues) => string }> = {
  block_response: { label: "Blocked replies", say: (v) => `${valueWords("block_response.type", v)}, kept ${valueWords("block_response.ttl", v)}` },
  ttl: { label: "Answer lifetimes", say: (v) => `${valueWords("ttl.min", v)} to ${valueWords("ttl.max", v)}` },
};

/** The value Reset writes back: what the profile inherits (the release's default). */
export function defaultOf(path: string, inherited: ProfileValues = INHERITED_DEFAULTS): unknown {
  const v = valueAt(inherited, path);
  return v === undefined ? schemaDefault(PROFILE_SCHEMA, path) : structuredClone(v);
}

function formatListWords(items: readonly string[], empty = "none"): string {
  return items.length ? items.map(escapeControl).join(", ") : empty;
}

const BUNDLE_LIST_PATHS = new Set(["block", "allow", "trial_bundles"]);

function formatSpecialPathWords(path: string, value: unknown): string | null {
  if (path === "traffic_alerts.lookup_providers") {
    return value === null ? "every security lookup provider" : formatListWords(value as string[]);
  }
  if (path === "forward_zones") return formatListWords(value as string[], "no forward zone");
  if (BUNDLE_LIST_PATHS.has(path)) return formatListWords(value as string[]);
  if (path === "lookup_providers") {
    return formatListWords((value as ProfileValues["lookup_providers"]).map((a) => a.provider));
  }
  return null;
}

/** A setting's value in words, for a collapsed section's "Changed from default" list. */
export function valueWords(path: string, v: ProfileValues): string {
  if (Object.hasOwn(LEAF, path)) {
    return LEAF[path as keyof typeof LEAF].say(v);
  }
  const value = valueAt(v, path);
  const special = formatSpecialPathWords(path, value);
  if (special !== null) return special;
  if (value === null || value === undefined) return "—";
  const say = SAY[path];
  if (say) return say(value as never);
  return typeof value === "string" || typeof value === "number" || typeof value === "boolean" ? String(value) : JSON.stringify(value);
}

// ---------------------------------------------------------------------------------------------
// Checks (apps/picket-core/src/config/validate.rs)

export interface CheckContext {
  /** True for a profile being created: its id is checked. */
  creating: boolean;
  existingIds: string[];
  /** DNS names already used by other profiles. */
  existingDnsNames?: string[];
}

const wholeIn = (n: unknown, min: number, max: number) => typeof n === "number" && Number.isInteger(n) && n >= min && n <= max;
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
  "block_response.ipv4": address(isIpv4Address, "Not an IPv4 address. Write it as 192.168.1.2."),
  "block_response.ipv6": address(isIpv6Address, "Not an IPv6 address. Write it as fd00::2."),
  "block_response.ttl": whole(0, 86_400, "A whole number of seconds from 0 to 86,400 (one day)."),
  "temporary_allows.max_duration": {
    ok: (x) => {
      const d = typeof x === "string" ? parseCoreDuration(x) : null;
      return d !== null && (d === 0 || (d >= 60 && d <= 72 * 3600));
    },
    problem: "0s to deny, or from 1 minute to 72 hours.",
  },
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
      return v.temporary_allows.self_service ? null : `not shown while ${FIELDS["temporary_allows.self_service"].label} is not Self-service`;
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
  let savedValues: ProfileValues | undefined;
  let defaults: ProfileValues | undefined;
  for (const [path, limit] of Object.entries(LIMITS)) {
    if (limit.ok(valueAt(out, path))) continue;
    savedValues ??= valuesOf(saved);
    const kept = valueAt(savedValues, path);
    if (limit.ok(kept)) {
      out = withValue(out, path, kept);
    } else {
      defaults ??= valuesOf(undefined);
      out = withValue(out, path, valueAt(defaults, path));
    }
  }
  return out;
}

/** Maximum number of bundles a single profile may trial simultaneously (enforced by Core). */
export const MAX_TRIAL_BUNDLES = 64;

/** The form's own checks, by field path: the ones core makes that need no other object. */
export function validateProfile(v: ProfileValues, ctx: CheckContext): Record<string, string> {
  const out: Record<string, string> = {};
  const name = v.name.trim();
  if (name === "") out.name = "Give the profile a name.";
  else if (name.length > 128) out.name = "A name has at most 128 characters.";
  if (ctx.creating) {
    if (v.id === "") out.id = "Give the profile an id: UniFi groups and tags, policy tags and browser lists use it, and it never changes.";
    else if (!isProfileId(v.id)) out.id = "An id is a DNS label: lowercase letters, digits and hyphens, at most 63, no hyphen at either end, not none and not ending in -all.";
    else if (ctx.existingIds.includes(v.id)) out.id = "Another profile has this id.";
  }
  if (v.dns_name === "") out.dns_name = "Give the profile a DNS name: it is part of its DoH URL and DoT name.";
  else if (v.dns_name === "none") out.dns_name = "none is reserved.";
  else if (!isDnsLabel(v.dns_name)) out.dns_name = "A DNS name is a DNS label: lowercase letters, digits and hyphens, at most 63, no hyphen at either end.";
  else if ((ctx.existingDnsNames ?? []).includes(v.dns_name)) out.dns_name = "Another profile uses this DNS name.";
  const twice = (list: string[]) => list.find((b, i) => list.indexOf(b) !== i);
  for (const f of ["block", "allow", "trial_bundles"] as const) {
    const d = twice(v[f]);
    if (d) out[f] = `${escapeControl(d)} is listed twice.`;
  }
  const both = v.trial_bundles.find((b) => v.block.includes(b));
  if (both && !out.trial_bundles) out.trial_bundles = `${escapeControl(both)} is also in the block list: enforce it or keep it on trial, not both.`;
  else if (v.trial_bundles.length > MAX_TRIAL_BUNDLES && !out.trial_bundles) {
    out.trial_bundles = `A profile can trial at most ${MAX_TRIAL_BUNDLES} bundles at a time.`;
  }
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
  for (const path of ["block_response.ipv4", "block_response.ipv6", "block_response.ttl", "temporary_allows.max_duration", "ttl.min", "ttl.max"]) limit(path);
  if (!out["ttl.max"] && typeof v.ttl.min === "number" && typeof v.ttl.max === "number" && wholeIn(v.ttl.min, 0, 604_800) && v.ttl.min > v.ttl.max) out["ttl.max"] = "The longest lifetime cannot be shorter than the shortest.";
  return out;
}

/** Blocked-reply warnings that can apply independently (custom IP firewall note and 890s edge cap). */
export function profileBlockedWarnings(v: ProfileValues): string[] {
  const out: string[] = [];
  if (v.block_response.type === "custom_ip") {
    out.push(
      "Blocked answers open no firewall entry. Check that clients can reach the block page locally or through a permanent exception in the network firewall.",
    );
  }
  if ((v.block_response.ttl ?? 0) > 890) {
    out.push("Edges hold a blocked reply for at most 890 seconds: a longer lifetime is cut to that.");
  }
  return out;
}

/** What is worth a warning in each section (a field's `section`), said there and marked on its card. */
export function profileWarnings(v: ProfileValues, saved?: ProfileValues): Record<string, string> {
  const out: Record<string, string> = {};
  if (saved && saved.dns_name !== "" && v.dns_name !== saved.dns_name)
    out.basics = "Clients still configured with the old DoH URL or DoT name will be refused once edges apply this change.";
  if (v.block.length === 0 && !v.lookup_providers.some((a) => a.timing === "before_answer")) out.block = "With no block bundle and no lookup asked before answering, this profile blocks nothing.";
  if (v.query_log === "blocked_and_problems") {
    const feeds =
      v.traffic_alerts.feed_categories.length > 0
        ? "A name that a feed lists later raises almost no alert for answers given before. "
        : "";
    out.query_log = `${feeds}The DNSSEC audit and the comparison with other resolvers see almost none of this profile's answers. Choose All queries for a profile that needs these alerts.`;
  }
  if (v.trial_bundles.length > 0 && v.query_log !== "all") out.trial = trialCoverage(v.query_log).text;
  const blocked = profileBlockedWarnings(v);
  if (blocked.length > 0) out.blocked = blocked.join(" ");
  return out;
}

// ---------------------------------------------------------------------------------------------
// The trial list and the block list

type Lists = Pick<ProfileValues, "block" | "trial_bundles">;

/**
 * Enforce (core.md §12): the bundle leaves the trial list and joins the end of the block list.
 * Null when it is not on trial (any more). The one transform both ways of enforcing use: the
 * staged row on a profile's Settings tab and the trial page's action.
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
export function syncScopesNaming(bundle: string, v: Pick<ProfileValues, "lookup_providers">, providers: readonly LookupProviderDef[]): string[] {
  return v.lookup_providers
    .filter((a) => a.timing === "before_answer")
    .filter((a) => {
      const scope = providers.find((p) => p.id === a.provider)?.scope;
      return a.include_bundles.includes(bundle) || a.exclude_bundles.includes(bundle) || (scope?.include_bundles ?? []).includes(bundle) || (scope?.exclude_bundles ?? []).includes(bundle);
    })
    .map((a) => a.provider);
}

/**
 * The bundles a trial can start with: regular block bundles (excluding generated single-feed trial
 * bundles) that the profile does not already block with or trial, and that no before-answering
 * lookup of the profile has in its scope (core refuses those: the edge would need the bundle for
 * the scope, and a trial bundle is never sent to an edge). The others are listed with the reason.
 */
export function trialChoices(v: Lists & Pick<ProfileValues, "lookup_providers">, bundles: readonly BundleDef[], providers: readonly LookupProviderDef[]): BundleChoice[] {
  return bundles
    .filter((b) => (b.purpose ?? "block") === "block" && !b.trial_profile && !v.trial_bundles.includes(b.id ?? ""))
    .map((bundle) => {
      const id = bundle.id ?? "";
      const scopes = syncScopesNaming(id, v, providers);
      let blocked: string | null = null;
      if (v.block.includes(id)) {
        blocked = "already blocks for this profile";
      } else if (scopes.length > 0) {
        blocked = `in the scope of the before-answering lookup ${scopes.map(escapeControl).join(", ")}`;
      }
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
// Trials (apps/picket-core/src/logs/trial.rs)

/** What a trial records for a profile's queries under its current query log setting. */
export function trialCoverage(query_log: string): { tone: "ok" | "attention" | "critical"; text: string } {
  if (query_log === "all") return { tone: "ok", text: "This profile now logs all queries, so every query it answers from now on is checked." };
  return {
    tone: "attention",
    text: "This profile logs only blocked and problem queries. Active trials still collect matching queries from gateways while running; extra collection stops as soon as the trial ends.",
  };
}
