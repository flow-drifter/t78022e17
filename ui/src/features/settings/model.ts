// The settings of Picket itself as the Settings page shows them (DESIGN §6.3, §11): one entry per
// setting core stores (settings.rs `KEYS`), with its label, what it does, the tab it is on, when a
// change takes effect and what core accepts. The page is built from these entries and no schema
// form: a setting core adds fails `model.test.ts` until it is given words here.
//
// Core stores one row per key and a save replaces a key's value whole (`resolver` and
// `alerts.delays` are one key each): the page sends each changed key whole. The cross-check is
// shown as one setting but stored per field (`crosscheck.enabled`, …; #71): the page sends the
// fields that changed only, so the others keep following core's defaults. Core answers
// the value in effect and which keys it stores (`SettingsView.stored`, API-NEEDS A-11): a stored
// key, or one the draft changes, is overridden, even at its default (#71). Inherit is the one way to remove a
// stored value: it sends `null` for the key, and the setting then follows core's default, also
// when a later version changes it. A value typed in that happens to equal the default is sent as
// typed.
import type { Issue, SettingsView } from "@/api/types";
import { ApiError } from "@/api/errors";
import { formatSeconds, parseDuration } from "@/lib/format";
import { deepEqual } from "@/lib/merge";
import { isSchemaDefault, schemaDefault } from "@/lib/provenance";
import { isAddressOrRange } from "@/components/patterns/inputs";
import { delayLabel } from "./alert-delays";
import type { SettingsTab } from "./tabs";

export type Settings = SettingsView["settings"];

/** The tabs whose settings share one draft and one save. The others act on their own. */
export const FORM_TABS: readonly SettingsTab[] = ["web", "retention", "alerts", "dnssec", "feeds"];

/** Tab ids of the old Settings page that links and bookmarks may still carry. */
export const OLD_TABS: Record<string, SettingsTab> = { resolver: "feeds", crosscheck: "dnssec" };

/** When a saved change takes effect, where that is not "at once". */
export type Applies = "restart" | "sessions";

/**
 * In words. Core's document says when the session limits apply (in their descriptions, which
 * `model.test.ts` checks still say so); that the ports and the certificate are read when core
 * starts is known from core's source only, until its document states it (API-NEEDS A-12).
 */
export const APPLIES_TEXT: Record<Applies, string> = {
  restart: "Takes effect when picket-core is restarted. Until then core keeps using the previous value.",
  sessions: "Takes effect at once, for sign-ins that are already open too.",
};

export type Control =
  | { kind: "port" }
  | { kind: "optional-port" }
  /** `maxS` null: core sets no upper bound. */
  | { kind: "duration"; units: readonly ("s" | "m" | "h" | "d")[]; minS: number; maxS: number | null; range: string }
  | { kind: "int"; unit: string; min: number; max: number }
  | { kind: "bind" }
  | { kind: "switch" }
  /** IP addresses as literals, no ranges (settings.rs `normalize_web_addresses`). */
  | { kind: "addresses"; placeholder?: string }
  | { kind: "names"; placeholder?: string }
  | { kind: "path" | "origin" }
  /** Drawn by the tab itself. */
  | { kind: "custom" };

export interface SettingDef {
  /** Core's key (settings.rs `KEYS`): the unit a save names, and the one core's refusals name. */
  key: string;
  tab: SettingsTab;
  label: string;
  help: string;
  control: Control;
  applies?: Applies;
}

const RETENTION: Control = { kind: "duration", units: ["h", "d"], minS: 3600, maxS: 366 * 86_400, range: "between 1 hour and 366 days" };
/** settings.rs `check_window`: the bounds of both audits' "again after" times. */
export const WINDOW_S = { min: 60, max: 30 * 86_400 };
const WINDOW: Control = { kind: "duration", units: ["m", "h", "d"], minS: WINDOW_S.min, maxS: WINDOW_S.max, range: "between 1 minute and 30 days" };
const RATE: Control = { kind: "int", unit: "requests per minute", min: 1, max: 100_000 };

const retention = (name: string, label: string, help: string): SettingDef => ({ key: `retention.${name}`, tab: "retention", label, help, control: RETENTION });

export const SETTINGS: SettingDef[] = [
  // Access
  { key: "web.port", tab: "web", label: "Web port", help: "Serves administration, its API and the status-only health check.", control: { kind: "port" }, applies: "restart" },
  { key: "web.bind", tab: "web", label: "Administration bind address", help: "One local IP address. Leave empty to listen on all addresses.", control: { kind: "bind" }, applies: "restart" },
  { key: "web.tls", tab: "web", label: "HTTPS certificate", help: "How the web port is secured.", control: { kind: "custom" }, applies: "restart" },
  { key: "web.cert_file", tab: "web", label: "Certificate file", help: "The PEM certificate chain, as an absolute path on the machine core runs on.", control: { kind: "path" }, applies: "restart" },
  { key: "web.key_file", tab: "web", label: "Private key file", help: "The PEM private key that belongs to the certificate, as an absolute path on the machine core runs on.", control: { kind: "path" }, applies: "restart" },
  { key: "web.names", tab: "web", label: "Names of this server", help: "DNS names people open this page by. They must be under one of the LAN CA's zones. With none, it is picket. and the first zone. The managed certificate is issued for them, edges answer them with this server's address, and requests for any other name are refused.", control: { kind: "names", placeholder: "picket.home.arpa" } },
  { key: "web.addresses", tab: "web", label: "Extra addresses of this server", help: "IP addresses this server is reached at that it does not have itself, such as a forwarded address or that of a container's host. Edges then answer this server's names with them instead of its own addresses.", control: { kind: "addresses", placeholder: "192.168.1.10" } },
  { key: "downloads.port", tab: "web", label: "Downloads port", help: "Serves lists, the LAN CA root and browser extension builds without a session.", control: { kind: "port" }, applies: "restart" },
  { key: "downloads.bind", tab: "web", label: "Downloads bind address", help: "One local IP address for both download ports. Leave empty to listen on all addresses.", control: { kind: "bind" }, applies: "restart" },
  { key: "downloads.public_url", tab: "web", label: "Public downloads URL", help: "If a reverse proxy publishes downloads, enter its HTTPS origin without a path. Leave empty to use the listener address.", control: { kind: "origin" } },
  { key: "downloads.http_port", tab: "web", label: "Plain HTTP port for lists", help: "Optional unencrypted port for lists and the LAN CA root only. Verify the root fingerprint before installing it.", control: { kind: "optional-port" }, applies: "restart" },
  { key: "metrics.enabled", tab: "web", label: "Enable metrics export", help: "Allow monitoring systems to read /metrics without signing in. When off, Core closes this listener.", control: { kind: "switch" }, applies: "restart" },
  { key: "metrics.port", tab: "web", label: "Metrics port", help: "Use this port for the Prometheus scrape target.", control: { kind: "port" }, applies: "restart" },
  { key: "metrics.bind", tab: "web", label: "Metrics bind address", help: "One local IP address. Leave empty to listen on all addresses.", control: { kind: "bind" }, applies: "restart" },
  { key: "web.session_idle", tab: "web", label: "Sign out after inactivity", help: "A sign-in ends this long after its last request from any open tab. Live updates do not count as activity.", control: { kind: "duration", units: ["m", "h", "d"], minS: 300, maxS: 7 * 86_400, range: "between 5 minutes and 7 days" }, applies: "sessions" },
  { key: "web.session_lifetime", tab: "web", label: "Longest sign-in", help: "A sign-in ends this long after it began, however active it is. At least the inactivity time.", control: { kind: "duration", units: ["m", "h", "d"], minS: 300, maxS: 30 * 86_400, range: "at least the inactivity time and at most 30 days" }, applies: "sessions" },
  { key: "edge_api.port", tab: "web", label: "Edge port", help: "The port edges connect to. Edges that are already set up keep using the port they were given: change it only together with them.", control: { kind: "port" }, applies: "restart" },
  { key: "edge_api.bind", tab: "web", label: "Edge API bind address", help: "One local IP address for mutually authenticated edge connections. Leave empty for all addresses. Existing edges must be able to reach this address after restart.", control: { kind: "bind" }, applies: "restart" },
  { key: "edge_dns.port", tab: "web", label: "DNS port on edges", help: "The port every edge answers plain DNS on. Picket’s redirects in UniFi send port 53 there, so devices never use it directly. Changing it interrupts DNS on redirected networks until UniFi applies the new rules, usually a few seconds.", control: { kind: "port" } },
  { key: "edge_dns.name", tab: "web", label: "Name for encrypted DNS", help: "The name devices use for DNS over HTTPS and TLS. Every edge answers it with its own address on the device's network, so one name works everywhere. It must be under one of the LAN CA's zones. Leave it empty to turn encrypted DNS off, and with it the browser extension's temporary allows.", control: { kind: "custom" } },
  { key: "edge_dns.doh_port", tab: "web", label: "DNS over HTTPS port on edges", help: "Browsers and the browser extension use it. UniFi OS holds port 443 itself.", control: { kind: "port" } },
  { key: "edge_dns.dot_port", tab: "web", label: "DNS over TLS port on edges", help: "Most devices only try port 853.", control: { kind: "port" } },
  // Retention
  retention("query_logs", "Query log", "Recorded queries with their attribution and what would have been blocked. Also how long published configurations and what edges could not yet send are kept."),
  retention("metrics", "Charts", "The series behind every chart. A chart cannot look further back than this."),
  retention("bundle_versions", "Old bundle versions", "Versions of bundles and lookup verdicts, counted from when the last edge stopped using them."),
  retention("raw_downloads", "Earlier feed downloads", "How long a feed's earlier downloads may be kept, to compare an update with the ones before. The download a feed's entries were last read from is always kept."),
  {
    key: "retention.raw_downloads_previous",
    tab: "retention",
    label: "Earlier downloads kept per feed",
    help: "The most earlier downloads a feed keeps beside the one its entries were last read from. With 0, an update cannot be compared with the one before, and damaged entries can be rebuilt from the current download only.",
    control: { kind: "int", unit: "files", min: 0, max: 64 },
  },
  retention("feed_entries", "Removed feed entries", "Entries a feed no longer contains, kept so a found-later check can still name the feed."),
  retention("feed_runs", "Feed download history", "The record of each download and what it changed."),
  retention("feed_checks", "Feed check history", "The record of each check for new content, which feed schedules are learned from."),
  retention("lookup_blocks", "Lookup provider blocks", "Queries a lookup provider blocked."),
  retention("dnssec_results", "DNSSEC audit results", "The outcome of each audited answer."),
  retention("temp_allows", "Ended temporary allows", "Temporary allows after they ended or were revoked."),
  retention("config_changes", "Change history", "The record of who changed which setting or object (Settings, History)."),
  retention("edge_events", "Edge events", "What edges reported about themselves: restarts, updates, failures."),
  retention("safety_findings", "Resolved list findings", "List safety findings and policy drops after they were resolved."),
  // Alerts
  { key: "alerts.delays", tab: "alerts", label: "Delay before alerting", help: "How long a condition must hold before its alert opens.", control: { kind: "custom" } },
  { key: "alerts.feed_stale_days", tab: "alerts", label: "Unchanged-feed alert, accepted false alarms", help: "A feed is reported as not changing when its content stays the same for longer than its own history makes likely. This sets how rarely that may be a false alarm: about one per feed in this many days. A larger number alerts later.", control: { kind: "int", unit: "days per false alarm", min: 1, max: 3650 } },
  { key: "alerts.evidence_per_alert", tab: "alerts", label: "Evidence kept per alert", help: "The most query records kept as evidence with one alert. Evidence stays with the alert until the alert is deleted, past the query log's retention.", control: { kind: "int", unit: "records", min: 10, max: 100_000 } },
  { key: "alerts.evidence_total_mib", tab: "alerts", label: "Evidence storage limit", help: "The most disk space all alert evidence may use. When it is full, new alerts keep no evidence, and an alert says so.", control: { kind: "int", unit: "MiB", min: 1, max: 65_536 } },
  // Audits
  { key: "dnssec.audit.enabled", tab: "dnssec", label: "DNSSEC audit", help: "Core checks the DNSSEC signatures of answers devices already received, and alerts when one fails. It never delays or changes an answer.", control: { kind: "custom" } },
  { key: "dnssec.group", tab: "dnssec", label: "Upstream group that answers the audit", help: "Core asks this group's upstreams itself for the keys that sign each audited answer, over DNS over TLS or DNS over HTTPS. No edge is involved.", control: { kind: "custom" } },
  { key: "dnssec.dedupe_window", tab: "dnssec", label: "Audit the same answer again after", help: "An answer already audited is not audited again within this time.", control: WINDOW },
  { key: "dnssec.max_per_minute", tab: "dnssec", label: "Audit lookup limit", help: "The most lookups per minute the audit may make. Answers beyond it wait in the queue.", control: RATE },
  { key: "crosscheck", tab: "dnssec", label: "Cross-check", help: "DNSSEC cannot prove answers in unsigned zones. With the cross-check on, core asks an independent resolver about answers that look like an upstream blocking or redirecting a name, and alerts when the two disagree.", control: { kind: "custom" } },
  // Downloads and lookups
  { key: "resolver", tab: "feeds", label: "Resolver for Picket's own lookups", help: "How core finds the servers of feeds and lookup providers.", control: { kind: "custom" } },
  { key: "feeds.max_download_mib", tab: "feeds", label: "Largest feed download", help: "A feed file larger than this, counted after decompression, is refused. It also bounds a file imported by hand.", control: { kind: "int", unit: "MiB", min: 1, max: 4096 } },
  { key: "feeds.max_per_provider", tab: "feeds", label: "Most feeds per provider", help: "A feed provider that lists more files than this gets only this many feeds, and an alert says so.", control: { kind: "int", unit: "feeds", min: 1, max: 1000 } },
  { key: "lookups.verdict_delta_s", tab: "feeds", label: "Send new lookup verdicts to edges every", help: "How often verdicts from lookup providers that changed are sent to edges. Shorter reacts faster and sends more often.", control: { kind: "int", unit: "seconds", min: 10, max: 86_400 } },
  { key: "lists.profile_recheck_interval", tab: "feeds", label: "Rebuild browser lists at most every", help: "A browser list is trimmed to the names that still resolve. This is the most often a DNS change rebuilds it.", control: { kind: "duration", units: ["m", "h", "d"], minS: 60, maxS: null, range: "of at least 1 minute" } },
];

/**
 * Settings core stores that this page shows without a control: what changing them means is
 * decided elsewhere. The LAN CA's zones make a new root (the LAN CA page).
 */
export const MANAGED_KEYS = ["lanca.zones"] as const;

export const SETTING: Record<string, SettingDef> = Object.fromEntries(SETTINGS.map((s) => [s.key, s]));

/** Field path → label, for a form's error summary. */
export const LABELS: Record<string, string> = Object.fromEntries(SETTINGS.map((s) => [s.key, s.label]));

/** A form's values: each setting by its key, under `RESET` the keys Reset was pressed for, and under `STORED` the keys core stores. */
export type Values = Record<string, unknown>;

/** The keys whose stored value the save removes (`null`): set by Reset, cleared by editing the setting again. */
export const RESET = "$reset";

export const resetKeys = (v: Values): string[] => (v[RESET] as string[] | undefined) ?? [];

/**
 * The keys core stored when the values were read (`SettingsView.stored`), of the settings the form
 * holds. Part of the values, so a pin or unpin elsewhere is a change under the draft even where
 * the value stays (#249).
 */
export const STORED = "$stored";

const isUnder = (key: string, stored: string) => stored === key || stored.startsWith(`${key}.`);

/** The stored keys of a setting: its own, or each stored field of one stored per field. */
export const storedOf = (v: Values, key: string): string[] => ((v[STORED] as string[] | undefined) ?? []).filter((s) => isUnder(key, s));

function at(obj: unknown, key: string): unknown {
  let cur = obj;
  for (const k of key.split(".")) {
    if (cur === null || typeof cur !== "object" || !Object.hasOwn(cur, k)) return undefined;
    cur = Object.getOwnPropertyDescriptor(cur, k)?.value;
  }
  return cur;
}

/** The default core's OpenAPI document states for a setting. */
export function defaultOf(key: string): unknown {
  return schemaDefault("Settings", key);
}

/** Each setting's value in effect (what core answered, or its default for a key the answer leaves out), and which of them core stores. */
export function valuesOf(settings: Settings, stored: readonly string[] = []): Values {
  const out: Values = {};
  for (const s of SETTINGS) {
    const v = at(settings, s.key);
    out[s.key] = v === undefined ? defaultOf(s.key) : v;
  }
  out[RESET] = [];
  out[STORED] = stored.filter((k) => SETTINGS.some((s) => isUnder(s.key, k)));
  return out;
}

const isDuration = (key: string) => SETTING[key]?.control.kind === "duration";

/** Whether two values of a setting mean the same to core (`3d` and `72h` do). */
export function sameValue(key: string, a: unknown, b: unknown): boolean {
  if (isDuration(key)) {
    const [x, y] = [parseDuration(a as string), parseDuration(b as string)];
    if (x !== null && y !== null) return x === y;
  }
  return deepEqual(a, b);
}

/** Whether a value is what core would use with nothing stored. */
export function isDefault(key: string, value: unknown): boolean {
  if (isDuration(key)) return sameValue(key, value, defaultOf(key));
  return isSchemaDefault("Settings", key, value);
}

/** A value of a setting in words, where its control has plain ones (a number, a duration, a list, a switch). Undefined for a structured value. */
export function valueWords(key: string, value: unknown): string | undefined {
  const c = SETTING[key]?.control;
  if (!c) return undefined;
  if (c.kind === "duration") return typeof value === "string" ? formatSeconds(parseDuration(value)) : undefined;
  if (c.kind === "int") return `${Number(value).toLocaleString("en-US")} ${c.unit}`;
  if (c.kind === "optional-port" && value === null) return "no port";
  if (c.kind === "port" || c.kind === "optional-port") return typeof value === "number" || typeof value === "string" ? String(value) : "";
  if (c.kind === "bind") {
    if (value == null) return "all addresses";
    return typeof value === "string" ? value : "";
  }
  if (c.kind === "addresses" || c.kind === "names") return Array.isArray(value) && value.length > 0 ? value.join(", ") : "none";
  if (c.kind === "path" || c.kind === "origin") {
    if (value === null) return "none";
    return typeof value === "string" ? value : "";
  }
  if (typeof value === "boolean") return value ? "on" : "off";
  return undefined;
}

/** A setting's default in words, for "Default would be …". Undefined when words would not help (a structured value). */
export function defaultWords(key: string): string | undefined {
  if (!SETTING[key]) return undefined;
  if (key === "web.tls") return "a certificate from the LAN CA";
  if (key === "dnssec.group") return "the Cloudflare group";
  if (key === "resolver") return "the host's resolver";
  return valueWords(key, defaultOf(key));
}

/** A setting's value in words, one its tab draws itself included. */
export function storedWords(key: string, value: unknown): string {
  const plain = valueWords(key, value);
  if (plain !== undefined) return plain;
  if (key === "web.tls") return value === "file" ? "a certificate from files" : "a certificate from the LAN CA";
  if (typeof value === "string" || typeof value === "number") return String(value);
  if (value !== null && typeof value === "object" && "group" in value) return `the upstream group ${String(value.group)}`;
  return "changed";
}

/** The keys whose value differs between two sets of values. */
export function changedKeys(base: Values, values: Values): string[] {
  return SETTINGS.map((s) => s.key).filter((k) => !sameValue(k, base[k], values[k]));
}

/** The stored keys of a setting that were set (pinned) and reset (unpinned) between two reads. */
export function pinMoves(key: string, base: Values, now: Values): { set: string[]; reset: string[] } {
  const [was, is] = [storedOf(base, key), storedOf(now, key)];
  return { set: is.filter((k) => !was.includes(k)), reset: was.filter((k) => !is.includes(k)) };
}

/** The keys that moved between two reads: another value, or pinned or unpinned at the same one. */
export function movedKeys(base: Values, now: Values): string[] {
  return SETTINGS.map((s) => s.key).filter((k) => !sameValue(k, base[k], now[k]) || !deepEqual(storedOf(base, k), storedOf(now, k)));
}

/** Whether sending `change` for a setting (`changesOf`) undoes pins or unpins made elsewhere. */
export function undoesPins(key: string, change: unknown, moves: { set: string[]; reset: string[] }): boolean {
  const sent = (k: string) => (k === key || change === null ? change : (change as Record<string, unknown> | undefined)?.[k.slice(key.length + 1)]);
  return moves.set.some((k) => sent(k) === null) || moves.reset.some((k) => sent(k) !== null && sent(k) !== undefined);
}

/**
 * What a save sends for each changed key: its whole value, or `null` (remove the stored row) for
 * a key that was Reset and still holds the default.
 */
export function changesOf(base: Values, values: Values): Record<string, unknown> {
  const reset = resetKeys(values);
  // A Reset key core stores is sent as null even where its value already is the default (an
  // explicit `false` set here, #71): the save removes the row, so it follows the default again.
  const isStored = (k: string) => storedOf(base, k).length > 0;
  // A field of a setting stored per field (`crosscheck.max_per_minute`) Reset on its own: sent as
  // null for that field, the setting's other fields as they changed. It is sent whether or not
  // core's latest read still stores the field (another writer may have reset it too): null
  // removes nothing there. A Reset of the whole setting covers its fields: its null alone is sent.
  const fieldResets = (k: string) => (reset.includes(k) ? [] : reset.filter((r) => r.startsWith(`${k}.`)).map((r) => r.slice(k.length + 1)));
  const isField = (k: string) => FIELD_KEYS.some((f) => k.startsWith(`${f}.`));
  const keys = [...new Set([...changedKeys(base, values), ...reset.filter((k) => !isField(k) && isStored(k) && isDefault(k, values[k])), ...FIELD_KEYS.filter((k) => fieldResets(k).length > 0)])];
  return Object.fromEntries(
    keys.map((k) => {
      if (reset.includes(k) && isDefault(k, values[k])) return [k, null];
      if (FIELD_KEYS.includes(k)) return [k, { ...changedFieldsOf(base[k], values[k]), ...Object.fromEntries(fieldResets(k).map((f) => [f, null])) }];
      return [k, values[k]];
    }),
  );
}

/** Settings the page shows as one but core stores per field (#71): a save sends the fields that changed. */
export const FIELD_KEYS = ["crosscheck"];

/** The fields of an object setting whose values differ. */
function changedFieldsOf(base: unknown, value: unknown): Record<string, unknown> {
  const b = (base ?? {}) as Record<string, unknown>;
  const v = (value ?? {}) as Record<string, unknown>;
  return Object.fromEntries(Object.entries(v).filter(([f, x]) => !deepEqual(b[f], x)));
}

/** `PUT settings` takes a nested object: `{"web.port": 1}` goes as `{web: {port: 1}}`; a key core stores whole (`resolver`) stays one value, and `null` for the cross-check resets all its fields. */
export function patchOf(changes: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(changes)) {
    const parts = key.split(".");
    const leaf = parts.at(-1);
    if (leaf === undefined) continue;
    let cur = out;
    for (const p of parts.slice(0, -1)) cur = (cur[p] ??= {}) as Record<string, unknown>;
    cur[leaf] = value;
  }
  return out;
}

/**
 * Core names a refused setting by its key in the issue's `id` and leaves `field` empty
 * (settings.rs `validate`). A form shows problems by field, so each issue is given its key as
 * the field; several problems of one key are joined.
 */
export function settingsRefusal(e: unknown): unknown {
  if (!(e instanceof ApiError) || !e.issues.some((i) => i.entity === "settings" && i.id)) return e;
  const byKey = new Map<string, Issue>();
  const rest: Issue[] = [];
  for (const i of e.issues) {
    if (i.entity !== "settings" || !i.id || i.severity !== "error") {
      rest.push(i);
      continue;
    }
    // A key this page has no control for (`lanca.zones`) stays a problem of the whole save. A
    // field of a setting the page shows whole (`crosscheck.group`) is that setting's.
    const id = FIELD_KEYS.find((f) => i.id.startsWith(`${f}.`)) ?? i.id;
    const key = SETTING[id] ? id : null;
    if (!key) {
      rest.push({ ...i, field: null, message: `${i.id}: ${i.message}` });
      continue;
    }
    const had = byKey.get(key);
    byKey.set(key, had ? { ...had, message: `${had.message}; ${i.message}` } : { ...i, field: key });
  }
  return new ApiError(e.status, e.code, e.message, [...byKey.values(), ...rest], e.retryAfter, e.path);
}

const isPort = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= 65_535;

/** An IP address written out, not a range (core parses these as `IpAddr`). */
function isBindAddress(value: string) {
  const ip = value.trim();
  if (!isAddress(ip) || !isUnicast(ip)) return false;
  if (!ip.includes(":")) return true;
  // URL normalizes expanded and embedded dotted-decimal IPv6 spellings.
  const host = URL.parse("https://[" + ip + "]/")?.hostname;
  return !!host && !/^\[(fe[89ab][0-9a-f]:|::ffff:[0-9a-f]+:[0-9a-f]+\])/.test(host);
}

export const isAddress = (text: string) => !text.includes("/") && isAddressOrRange(text);

/** Whether core takes an address as one this server is reached at: a unicast address (settings.rs `normalize_web_addresses`). */
function isUnicast(text: string): boolean {
  const t = text.trim().toLowerCase();
  const v4 = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(t);
  if (v4) {
    const first = Number(v4[1]);
    return t !== "0.0.0.0" && t !== "255.255.255.255" && !(first >= 224 && first <= 239);
  }
  // `::` and its longer spellings (only zeros), and multicast (ff00::/8).
  return !/^[0:]+$/.test(t) && !/^ff[0-9a-f]{2}:/.test(t);
}

/**
 * The page's own checks, the same rules core applies (settings.rs `validate`), so a typo is
 * named beside its field without a round trip. Core's answer stays the authority.
 */
export function validate(v: Values): Record<string, string> {
  const bad: Record<string, string> = {};
  for (const s of SETTINGS) {
    const x = v[s.key];
    const c = s.control;
    if (c.kind === "port" && !isPort(x)) bad[s.key] = "Enter a port from 1 to 65535.";
    if (c.kind === "optional-port" && x !== null && !isPort(x)) bad[s.key] = "Enter a port from 1 to 65535, or leave it empty.";
    if (c.kind === "int" && !(typeof x === "number" && Number.isInteger(x) && x >= c.min && x <= c.max)) bad[s.key] = `Enter a whole number from ${c.min.toLocaleString("en-US")} to ${c.max.toLocaleString("en-US")}.`;
    if (c.kind === "duration") {
      const secs = parseDuration(x as string);
      if (secs === null || secs < c.minS || (c.maxS !== null && secs > c.maxS)) bad[s.key] = `Enter a time ${c.range}.`;
    }
    if (c.kind === "bind" && x != null && (typeof x !== "string" || !isBindAddress(x))) bad[s.key] = "Enter one local IP address or leave empty for all addresses.";
    if (c.kind === "addresses" && Array.isArray(x)) {
      const notAddress = x.map(String).filter((r) => !isAddress(r));
      const notUnicast = x.map(String).filter((r) => isAddress(r) && !isUnicast(r));
      if (notAddress.length > 0) bad[s.key] = `Every entry must be one IP address, written out; a range is not accepted here. Not an address: ${notAddress.join(", ")}.`;
      else if (notUnicast.length > 0) bad[s.key] = `Not an address a server is reached at (unspecified, broadcast or multicast): ${notUnicast.join(", ")}.`;
    }
  }
  const encrypted = typeof v["edge_dns.name"] === "string" && v["edge_dns.name"].trim() !== "";
  // Core's own ports, and the edges', each set on a machine of its own.
  for (const keys of [
    ["web.port", "edge_api.port", "downloads.port", "downloads.http_port", ...(v["metrics.enabled"] ? ["metrics.port"] : [])],
    ["edge_dns.port", ...(encrypted ? ["edge_dns.dot_port", "edge_dns.doh_port"] : [])],
  ]) {
    const ports = new Map<number, string>();
    for (const key of keys) {
      const port = v[key];
      if (!isPort(port)) continue;
      const first = ports.get(port);
      if (first) bad[key] = `Port ${port} is already used by ${SETTING[first]?.label}. Choose a different port.`;
      else ports.set(port, key);
    }
  }
  if (v["web.tls"] === "file") {
    for (const k of ["web.cert_file", "web.key_file"]) {
      const p = v[k];
      if (typeof p !== "string" || !p.startsWith("/")) bad[k] = "Enter the file's absolute path, starting with /.";
    }
  }
  const [idle, life] = [parseDuration(v["web.session_idle"] as string), parseDuration(v["web.session_lifetime"] as string)];
  if (idle !== null && life !== null && life < idle && !bad["web.session_lifetime"]) bad["web.session_lifetime"] = "The longest sign-in cannot be shorter than the inactivity time.";
  // settings.rs `validate`: the audit names its group.
  if (typeof v["dnssec.group"] === "string" && v["dnssec.group"].trim() === "") bad["dnssec.group"] = "Choose the upstream group that answers the audit.";
  const cc = v.crosscheck as Crosscheck | undefined;
  if (cc) {
    const problems: string[] = [];
    // settings.rs `validate`: an upstream group (#11) while on; a group named, if any, by its id.
    if (typeof cc.group === "string" && cc.group.trim() === "") problems.push("choose the cross-check's upstream group");
    else if (cc.enabled && !cc.group) problems.push("the cross-check needs an upstream group");
    if (!(Number.isInteger(cc.max_per_minute) && cc.max_per_minute >= 1 && cc.max_per_minute <= 100_000)) problems.push("the lookup limit must be from 1 to 100,000 per minute");
    const w = parseDuration(cc.dedupe_window);
    if (w === null || w < WINDOW_S.min || w > WINDOW_S.max) problems.push("the repeat time must be between 1 minute and 30 days");
    if (problems.length > 0) bad.crosscheck = `${problems.join("; ")}.`.replace(/^./, (c) => c.toUpperCase());
  }
  const r = v.resolver as ResolverValue | undefined;
  if (r && r !== "system" && !r.group.trim()) bad.resolver = "Choose the upstream group core asks, or use the host's resolver.";
  const delays = v["alerts.delays"] as Record<string, string> | undefined;
  const badDelays: string[] = [];
  for (const [kind, d] of Object.entries(delays ?? {})) {
    const secs = parseDuration(d);
    // A row whose number was cleared holds no time: say which one, by the name the row shows.
    if (secs === null) badDelays.push(`"${delayLabel(kind)}" has no time: enter one, or inherit the default`);
    else if (secs > 7 * 86_400) badDelays.push(`the delay for "${delayLabel(kind)}" must be at most 7 days`);
  }
  if (badDelays.length > 0) bad["alerts.delays"] = `${badDelays.join("; ")}.`.replace(/^./, (c) => c.toUpperCase());
  return bad;
}

export type Crosscheck = NonNullable<Settings["crosscheck"]> & {
  enabled: boolean;
  negative: boolean;
  sinkhole: boolean;
  dedupe_window: string;
  max_per_minute: number;
  group?: string | null;
};
export type ResolverValue = NonNullable<Settings["resolver"]>;
/** Core's resolver as a shared upstream group (#11): `{"group": "<id>"}`. */
export type ResolverGroup = Exclude<ResolverValue, string>;

/** The settings a change to which takes effect later or reaches open sign-ins, among `keys`. */
export function appliesLater(keys: string[]): { key: string; label: string; applies: Applies }[] {
  return keys.flatMap((k) => (SETTING[k]?.applies ? [{ key: k, label: SETTING[k].label, applies: SETTING[k].applies }] : []));
}
