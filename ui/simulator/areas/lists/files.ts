// The file of a manual feed: read, saved, added to, imported and exported. A save is stored at once and read a moment later.
import type { FeedDef } from "../../../src/api/types";
import { hash, sorted } from "../../ids";
import { FileAnswer, found, invalid, Refusal, type Schemas } from "../../routes";
import { iso } from "../../time";
import { Content, type Source } from "./content";
import { breadth, isRangeException, parseText, rulesOfLine, withoutNote, type Rule, type Totals } from "./rules";
import { keepsRule, versionOf, type ListsState } from "./state";

const READ_MS = 1_200;
const NONE: Totals = { dns: 0, ip: 0, browser: 0 };

export const feedOf = (s: ListsState, id: string) => found(s.def(id), "feed");

function manualOf(s: ListsState, id: string): FeedDef {
  const def = feedOf(s, id);
  if (def.provider) throw new Refusal(422, "invalid", `"${id}" is a provider feed: its file comes from its provider`);
  return def;
}
function ownOf(s: ListsState, id: string): FeedDef {
  const def = manualOf(s, id);
  if (def.picket) throw new Refusal(422, "invalid", `"${def.name}" is Picket's own list, which its releases keep up to date. Switch its rules off one by one, or the list in its bundle`);
  return def;
}

export function fileOf(s: ListsState, id: string): Schemas["FeedFile"] {
  const def = manualOf(s, id);
  const { file } = s.feed(id);
  if (!file) throw new Refusal(404, "not_found", "the feed has no file yet");
  const { comments, disabled } = parseText(file.text, def);
  return { content: file.text, comment_lines: comments, disabled_lines: disabled, saved_at: iso(file.savedAt), size: new TextEncoder().encode(file.text).length, version: file.version };
}

/** What a text changes: the rules it adds and those it takes away, by type. */
function difference(before: readonly Rule[], after: readonly Rule[]): { added: Totals; removed: Totals } {
  const count = (of: readonly Rule[], without: readonly Rule[]) => {
    const known = new Set(without.map((r) => `${r.type} ${r.raw}`));
    const out = { ...NONE };
    for (const r of of) if (!known.has(`${r.type} ${r.raw}`)) out[r.type] += 1;
    return out;
  };
  return { added: count(after, before), removed: count(before, after) };
}

/** Reads a saved file into the feed, if it is still the newest save. */
function read(s: ListsState, id: string, savedAt: number, kind: Schemas["RunKind"]) {
  const state = s.feed(id);
  const def = s.def(id);
  if (!def || state.file?.savedAt !== savedAt) return;
  const content = new Content(def, { text: state.file.text });
  const { errors, rules } = content.parsed;
  const limit = def.update_gates?.max_parse_error_ratio ?? 0.01;
  const ratio = errors.length / Math.max(1, errors.length + rules.length);
  const keeps = keepsRule(def);
  const change = difference(state.content.parsed.rules.filter(keeps), rules.filter(keeps));
  state.busy = false;
  delete state.pending;
  const shared = { kind, at: savedAt, content, total: s.totals(def, content), blob: hash(state.file.text), ...change };
  if (ratio > limit) {
    const error = `${errors.length} of ${errors.length + rules.length} rule lines can't be read (${(ratio * 100).toFixed(2)} % > ${(limit * 100).toFixed(2)} %)`;
    const row = s.run(id, { ...shared, status: "rejected", more: { gate: "parse_errors", gate_kind: "gate", error } });
    state.runs.unshift(row);
    state.pending = { row, source: content.source };
    s.tell(id, row);
    return;
  }
  const row = s.run(id, shared);
  state.runs.unshift(row);
  state.content = content;
  state.changedAt = savedAt;
  s.changed(id, row);
}

/** Stores a text as a feed's file. */
export function store(s: ListsState, id: string, text: string, kind: Schemas["RunKind"] = "save"): Schemas["SaveResult"] {
  const state = s.feed(id);
  const before = state.file;
  const changed = before?.text !== text;
  if (changed) {
    const savedAt = Math.max(s.core.now(), (before?.savedAt ?? 0) + 1);
    state.file = { text, savedAt, version: versionOf(text) };
    if (s.def(id)?.enabled !== false) {
      state.busy = true;
      s.core.after(READ_MS, () => read(s, id, savedAt, kind));
    }
  }
  return { changed, saved_at: iso(state.file?.savedAt ?? s.core.now()), version: state.file?.version ?? "", warnings: [] };
}

function refuseOther(s: ListsState, id: string, base: string | undefined) {
  const { file } = s.feed(id);
  const current = file?.version ?? "";
  if (base !== undefined && base !== current) throw new Refusal(409, "conflict", `the file changed since it was read (version ${current}); reload it and save again`);
}

/** The blocks of whole suffixes that rules make in the block bundles that hold the feed. */
export function broadBlocks(feed: string, rules: Iterable<Rule>): { feed: string; rule: string; line: number | null; breadth: string }[] {
  return [...rules].flatMap((r) => {
    const broad = breadth(r);
    return broad ? [{ feed, rule: r.raw, line: r.line, breadth: broad }] : [];
  });
}

export function refuseBroad(found: ReturnType<typeof broadBlocks>) {
  if (found.length === 0) return;
  const details = { total: found.length, more: false, rules: found.slice(0, 20) };
  throw new Refusal(409, "broad_blocks_review", "the file would make broad blocks effective; review them, then save again without review_broad", { details });
}

export function saveFile(s: ListsState, id: string, text: string, q: { base_version?: string; review_broad?: string }): Schemas["SaveResult"] {
  const def = ownOf(s, id);
  if (s.core.faults.has("conflicts")) {
    const state = s.feed(id);
    store(s, id, `${state.file?.text ?? ""}||saved-elsewhere.example^\n`);
  }
  refuseOther(s, id, q.base_version);
  if (q.review_broad === "true" && s.bundlesOf(id).some((b) => (b.purpose ?? "block") === "block")) {
    const known = new Set(s.feed(id).content.parsed.rules.map((r) => r.raw));
    refuseBroad(broadBlocks(id, parseText(text, def).rules.filter((r) => !known.has(r.raw))));
  }
  return store(s, id, text);
}

type Expected = { expect_action?: string; expect_rule_type?: string; expect_bundles?: string; expect_profiles?: string };

/** A rule added for somebody who looked at whom it reaches: that must still be so. */
function refuseOtherReach(s: ListsState, def: FeedDef, q: Expected) {
  const edited = (why: string) => new Refusal(409, "conflict", `the feed was edited while the file was saved: ${why}; reload it and try again`);
  if (def.enabled === false || def.format !== "adblock") throw edited("destination is no longer an enabled manual Adblock feed");
  const type = q.expect_rule_type === "ip" ? "ip" : "dns";
  const bundles = s.bundlesOf(def.id ?? "", type).filter((b) => ["allow", "block"].includes(b.purpose ?? "block"));
  const list = (text: string) => sorted(text.split(",").map((x) => x.trim()).filter(Boolean)).join();
  if (q.expect_bundles !== undefined && list(q.expect_bundles) !== sorted(bundles.map((b) => b.id ?? "")).join()) {
    throw edited("destination bundle reach changed since you reviewed it; review reach again");
  }
  const reached = s.core.config.profiles.list().filter((p) => bundles.some((b) => [...(p.allow ?? []), ...(p.block ?? [])].includes(b.id ?? "")));
  if (q.expect_profiles !== undefined && list(q.expect_profiles) !== sorted(reached.map((p) => p.id ?? "")).join()) {
    throw edited("affected profiles changed since you reviewed this destination; review reach again");
  }
}

const withLines = (text: string, lines: readonly string[]) => text + (text && !text.endsWith("\n") ? "\n" : "") + lines.map((l) => l + "\n").join("");

/** The lines that a text doesn't have yet. */
function missing(text: string, lines: readonly string[], format: FeedDef["format"] = "adblock"): string[] {
  const known = new Set(text.split(/\r?\n/).map((l) => withoutNote(l, format)));
  return lines.filter((l) => {
    const rule = withoutNote(l, format);
    if (known.has(rule)) return false;
    known.add(rule);
    return true;
  });
}

export function appendLines(s: ListsState, id: string, lines: readonly string[], q: Expected = {}): Schemas["SaveResult"] {
  const def = ownOf(s, id);
  if (Object.keys(q).length > 0) refuseOtherReach(s, def, q);
  if (q.expect_action === "allow" && lines.some((l) => isRangeException(withoutNote(l, "adblock")))) {
    throw new Refusal(422, "invalid", "an exception of a range exempts no addresses: write one exception per address, or put the range in an allow bundle");
  }
  const wrong = lines.find((l) => {
    const [rule] = rulesOfLine(1, l.trim(), def);
    // A name with a path is for browsers: it allows no name, and is no DNS or IP rule.
    const path = rule?.type === "browser" && rule.target.includes("/");
    const unfit = path && (q.expect_action === "allow" || q.expect_rule_type !== undefined);
    return !rule || unfit || (q.expect_action !== undefined && rule.effect !== q.expect_action);
  });
  if (wrong !== undefined) throw new Refusal(422, "invalid", `${JSON.stringify(wrong)} is not a rule that ${q.expect_action ?? "the feed"} takes`);
  const text = s.feed(id).file?.text ?? "";
  return store(s, id, withLines(text, missing(text, lines.map((l) => l.trim()), def.format)));
}

// Import and export

interface Given {
  text: string;
  /** What an export says of its feed. */
  settings: Schemas["ExportSettings"] | undefined;
  entries: number | null;
}

const textOf = (e: { raw?: string }) => e.raw ?? "";

/** The settings in an export of a MISP warninglist. Any other text has none. */
function mispSettings(text: string): Schemas["ExportSettings"] | undefined {
  if (!/^\s*\{/.test(text)) return undefined;
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Refusal(400, "bad_request", "the file isn't JSON that Picket can read");
  }
  const settings = value && typeof value === "object" && "picket_feed" in value ? value.picket_feed : undefined;
  return settings && typeof settings === "object" ? settings : undefined;
}

function given(body: unknown): Given {
  if (typeof body === "string") {
    return { text: body, settings: mispSettings(body), entries: null };
  }
  const { feed, entries = [] } = body as Schemas["FeedExport"];
  return { text: [...new Set(entries.map(textOf))].map((l) => l + "\n").join(""), settings: feed, entries: entries.length };
}

type Settings = { format?: string; category?: Schemas["Category"]; domains_as?: string; bare_ips?: string; strict_hostnames?: string; redirects?: string; client_rules?: string; browser_changes?: string };

const isFormat = (v: string | undefined): v is Schemas["FeedFormat"] => ["adblock", "hosts", "plain", "suricata", "misp-warninglist"].includes(v ?? "");

function settingsOf(q: Settings): Partial<FeedDef> {
  const options = {
    ...(q.domains_as === "exact" || q.domains_as === "subdomains" ? { domains_as: q.domains_as } : {}),
    ...(q.bare_ips === "keep" || q.bare_ips === "ignore" ? { bare_ips: q.bare_ips } : {}),
    ...(q.strict_hostnames === "true" ? { strict_hostnames: true } : {}),
  } as const;
  const policy = Object.fromEntries((["redirects", "client_rules", "browser_changes"] as const).filter((k) => q[k] === "drop").map((k) => [k, "drop" as const]));
  return {
    ...(isFormat(q.format) ? { format: q.format } : {}),
    ...(q.category ? { category: q.category } : {}),
    ...(Object.keys(options).length > 0 ? { format_options: options } : {}),
    ...(Object.keys(policy).length > 0 ? { rule_policy: policy } : {}),
  };
}

export function importNew(s: ListsState, body: unknown, q: Settings & { id?: string; name?: string }): Schemas["Imported"] {
  const { text, settings, entries } = given(body);
  const id = q.id ?? settings?.id ?? "";
  if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(id)) throw invalid("feed", id, "id", `"${id}" is not an id`, "bad_id");
  if (s.def(id)) throw new Refusal(409, "conflict", `feed ${id} exists`);
  const { left_out, misp_type, mixed_format_settings, ...own } = settings ?? {};
  if (mixed_format_settings) throw new Refusal(422, "invalid", "the export has entries of several formats");
  const misp = misp_type !== undefined || /^\s*\{/.test(text);
  const def: FeedDef = { category: "mixed", format: misp ? "misp-warninglist" : "adblock", enabled: true, ...own, ...settingsOf(q), id, name: q.name ?? own.name ?? id, provider: null, file: null };
  const read = parseText(text, def);
  if (read.rules.length + read.signatures.length === 0) throw new Refusal(422, "invalid", "the file has no rules that Picket can read");
  s.core.config.feeds.save(def);
  const saved = store(s, id, text, "import");
  return { feed: id, created: true, changed: true, entries: entries ?? read.rules.length, left_out: left_out ?? 0, run_queued: true, saved_at: saved.saved_at, version: saved.version, warnings: [] };
}

/** An import can add to a provider's feed only where the feed keeps what its source no longer has. */
function importIntoProvider(s: ListsState, def: FeedDef, lines: readonly string[]): number {
  const id = def.id ?? "";
  if (def.modes?.dns?.mode !== "aggregate" && def.modes?.ip?.mode !== "aggregate") {
    throw new Refusal(422, "invalid", "the feed takes each update of its provider as the whole list, so an import would be gone with the next one: set a rule type to keep adding");
  }
  const state = s.feed(id);
  const { source } = state.content;
  const start = state.content.last;
  const more: Source = "text" in source
    ? { text: withLines(source.text, lines) }
    : { ...source, count: source.count + lines.length, written: { ...source.written, ...Object.fromEntries(lines.map((l, i) => [start + 1 + i, l])) } };
  const before = s.totals(def);
  state.content = new Content(def, more);
  const total = s.totals(def);
  const now = s.core.now();
  const row = s.run(id, { kind: "import", at: now, total, added: { dns: total.dns - before.dns, ip: total.ip - before.ip, browser: 0 }, content: state.content });
  state.runs.unshift(row);
  state.changedAt = now;
  s.core.after(READ_MS, () => s.changed(id, row));
  return lines.length;
}

export function importInto(s: ListsState, id: string, body: unknown, q: Settings & { mode?: string; base_version?: string }): Schemas["Imported"] {
  const def = feedOf(s, id);
  const { text, settings, entries } = given(body);
  const format = q.format ?? settings?.format;
  if (format !== undefined && format !== (def.format ?? "adblock")) throw invalid("feed", id, "format", `the export's entries were read as ${format}, and this feed reads ${def.format}`, "import_settings");
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !/^[!#]/.test(l));
  if (lines.length === 0) throw new Refusal(422, "invalid", "the file has no rules that Picket can read");
  const done = { feed: id, created: false, left_out: settings?.left_out ?? 0, run_queued: true, warnings: [] };
  if (def.provider) {
    if (q.mode === "replace") throw new Refusal(422, "invalid", "a provider feed takes an import only as an addition (mode=merge)");
    const added = importIntoProvider(s, def, missing([...s.feed(id).content.file(keepsRule(def))].join(""), lines, def.format));
    return { ...done, changed: added > 0, entries: entries ?? lines.length, saved_at: null, version: null };
  }
  ownOf(s, id);
  refuseOther(s, id, q.base_version);
  const now = s.feed(id).file?.text ?? "";
  const saved = store(s, id, q.mode === "replace" ? text : withLines(now, missing(now, lines, def.format)), "import");
  return { ...done, changed: saved.changed, entries: entries ?? lines.length, saved_at: saved.saved_at, version: saved.version };
}

const settingsIn = (def: FeedDef): Schemas["ExportSettings"] => ({
  id: def.id, name: def.name, category: def.category, format: def.format, format_options: def.format_options, rule_policy: def.rule_policy, modes: def.modes,
  provider: def.provider, file: def.file,
});

function* jsonParts(s: ListsState, def: FeedDef): Generator<string> {
  const { content, runs } = s.feed(def.id ?? "");
  const seen = { first_seen_at: runs.at(-1)?.confirmed_at ?? iso(s.core.now()), last_seen_at: runs[0]?.confirmed_at ?? iso(s.core.now()) };
  yield `{"picket_feed_export":1,"exported_at":${JSON.stringify(iso(s.core.now()))},"feed":${JSON.stringify(settingsIn(def))},"entries":[`;
  let part: string[] = [];
  let first = true;
  const flush = () => {
    const text = (first ? "" : ",") + part.join(",");
    first = false;
    part = [];
    return text;
  };
  for (const r of content.rows(0, "", undefined, keepsRule(def))) {
    part.push(JSON.stringify({ rule_type: r.type, kind: kindOf(r), raw: r.raw, ...seen }));
    if (part.length >= 20_000) yield flush();
  }
  if (part.length > 0) yield flush();
  yield "]}\n";
}

export function exportFeed(s: ListsState, id: string, as: string | undefined): FileAnswer {
  const def = feedOf(s, id);
  if (as !== undefined && as !== "file" && as !== "json") throw new Refusal(400, "bad_request", "as is file or json");
  const json = as !== "file";
  const parts = json ? jsonParts(s, def) : s.feed(id).content.file(keepsRule(def));
  return new FileAnswer([...parts].join(""), json ? "application/json" : "text/plain; charset=utf-8", `${id}.${json ? "json" : "txt"}`);
}

/** About 120 bytes of a JSON entry are not its rule. */
export function exportSize(s: ListsState, id: string): Schemas["ExportSize"] {
  const def = feedOf(s, id);
  const { content } = s.feed(id);
  const total = s.totals(def);
  const entries = total.dns + total.ip + total.browser;
  const cap = (s.core.settings.feeds?.max_download_mib ?? 256) * 2 ** 20;
  const lines = def.format === "suricata" ? content.signatures : entries;
  return { entries, file_bytes: lines * content.lineBytes, json_bytes: entries * (content.lineBytes + 120), file_cap: cap, body_cap: cap * 32 };
}

const KINDS: Partial<Record<Rule["kind"], string>> = {
  dns_pattern: "pattern", dns_regex: "regex", ip_literal: "ip_literal", ip_range: "ip_range", browser_network: "network", browser_cosmetic: "cosmetic",
};
export const kindOf = (r: Rule) => (r.effect === "badfilter" ? "badfilter" : (KINDS[r.kind] ?? "name"));
