// Reads the lines of a list as Core does, as far as the console shows it: what a line matches, what it does, and
// which lines are comments.
import { splitRecord, splitRule } from "../../../src/features/bundles/rule-comment";
import { isFeedComment } from "../../../src/lib/feed-source-lines";
import type { FeedDef } from "../../../src/api/types";
import type { Schemas } from "../../routes";

export type Format = Schemas["FeedFormat"];
export type RuleType = Schemas["RuleType"];
export type Totals = Required<Schemas["TypeCounts"]>;
type MatchKind = keyof Schemas["MatchKindCounts"];

export interface Rule {
  line: number;
  raw: string;
  type: RuleType;
  kind: MatchKind;
  effect: "block" | "allow" | "rewrite" | "badfilter";
  /** The name, address or range it is written for; the pattern itself for one that has no such target. */
  target: string;
  /** What a rewrite answers with: a name, an address or a code. On an exception: it lifts rewrites only, of every feed. */
  answer?: string;
  important: boolean;
  /** It applies to some queries or clients only. */
  conditional: boolean;
  /** Tells whether a pattern matches a name. */
  matches?: (name: string) => boolean;
}

const V4 = /^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?$/;
const V6 = /^[\da-f]*:[\da-f:]+(?:\/\d{1,3})?$/i;
export const isAddress = (text: string) => V4.test(text) || V6.test(text);
const NAME = /^(?=.{1,253}$)[a-z\d_](?:[a-z\d_-]*[a-z\d_])?(?:\.[a-z\d_](?:[a-z\d_-]*[a-z\d_])?)*$/i;
const COSMETIC = /^[^\s#]*#[@?$%]*#/;
const RANGE_EXCEPTION = /^@@\|{0,2}([\da-f.:]+\/\d{1,3})\^?(?:\$(.*))?$/i;
/** What may be a name or an address by itself, with a note that Plain and Adblock lists take after it. */
const NOTED_VALUE = /^((?:\*?\.)?[\w.:/-]+)\s+[;!]/;
const NOTED_RULE = /^((?:@@)?\|\|[\w.-]+\^(?:\$important)?)\s+!--(?:\s|$)/;
const CONDITIONS = new Set(["dnstype", "client", "ctag", "denyallow"]);
/** The options for DNS. Core knows them in small letters only. */
const DNS_OPTIONS = new Set([...CONDITIONS, "dnsrewrite", "important", "badfilter"]);
const DNS_MODIFIERS = new Set([...DNS_OPTIONS, "all"]);

type Reads = Pick<FeedDef, "format" | "format_options">;
type Made = Pick<Rule, "type" | "kind" | "target"> & Partial<Rule>;

const rule = (line: number, raw: string, made: Made): Rule => ({ line, raw, effect: "block", important: false, conditional: false, ...made });
const address = (target: string): Made => ({ type: "ip", kind: target.includes("/") ? "ip_range" : "ip_literal", target: target.toLowerCase() });
const bareName = (target: string, { format_options }: Reads): Made => ({
  type: "dns",
  kind: format_options?.domains_as === "subdomains" ? "dns_subdomains" : "dns_exact",
  target: target.toLowerCase(),
});

/** A line without the note at its end. */
export function withoutNote(line: string, format: FeedDef["format"]): string {
  const text = line.trim();
  const value = format === "plain" || format === "adblock" ? NOTED_VALUE.exec(text)?.[1] : undefined;
  if (value && (isAddress(value) || NAME.test(value.replace(/^\*?\./, "")))) return value;
  return (format === "adblock" && NOTED_RULE.exec(text)?.[1]) || splitRecord(text, format).rule;
}

/** An exception of a range of addresses: a rule for browsers, which exempts none. */
export function isRangeException(rule: string): boolean {
  const found = RANGE_EXCEPTION.exec(rule);
  const options = found?.[2]?.split(",").map((option) => option.split("=", 1)[0] ?? "") ?? [];
  // The end of an IPv6 address can be written as IPv4 (`::ffff:192.0.2.0`).
  const range = found?.[1]?.replace(/:\d{1,3}(?:\.\d{1,3}){3}\//, ":0/") ?? "";
  return isAddress(range) && options.every((name) => name !== "badfilter" && DNS_OPTIONS.has(name));
}

function wildcard(pattern: string): (name: string) => boolean {
  const anchored = /^(\|{0,2})(.*?)(\^?)$/.exec(pattern);
  const body = (anchored?.[2] ?? pattern).replace(/[.+?{}()|[\]\\]/g, String.raw`\$&`).replaceAll("*", "[^.]*");
  const start = { "||": String.raw`(?:^|\.)`, "|": "^" }[anchored?.[1] ?? ""] ?? "";
  const regex = new RegExp(start + body + (anchored?.[3] ? "$" : ""), "i");
  return (name) => regex.test(name);
}

function expression(text: string): Pick<Rule, "matches"> | undefined {
  try {
    const regex = new RegExp(text.slice(1, -1), "i");
    return { matches: (name) => regex.test(name) };
  } catch {
    return undefined;
  }
}

/** What the part before the modifiers matches. */
function pattern(text: string, reads: Reads): Made | undefined {
  if (/^\/.+\/$/.test(text)) {
    const made = expression(text);
    return made && { type: "dns", kind: "dns_regex", target: text, ...made };
  }
  const inner = text.replace(/^\|{1,2}/, "").replace(/\^$/, "");
  if (isAddress(inner)) return reads.format_options?.bare_ips === "ignore" && inner === text ? undefined : address(inner);
  if (inner.includes("*") && !/\s/.test(inner)) return { type: "dns", kind: "dns_pattern", target: text, matches: wildcard(text) };
  // With a path it is for browsers.
  if (NAME.test(/^([^/]+)\/./.exec(inner)?.[1] ?? "")) return { type: "browser", kind: "browser_network", target: text };
  if (!NAME.test(inner)) return undefined;
  if (text.startsWith("||")) return { type: "dns", kind: "dns_subdomains", target: inner.toLowerCase() };
  if (text.startsWith("|")) return { type: "dns", kind: "dns_exact", target: inner.toLowerCase() };
  return bareName(inner, reads);
}

interface Modifiers {
  exception: boolean;
  conditional: boolean;
  important: boolean;
  badfilter: boolean;
  /** One has capital letters (`$IMPORTANT`), and Core refuses an option that it doesn't know. */
  unknown: boolean;
  /** Some only mean something to a browser. */
  browser: boolean;
  rewrite: string | undefined;
}

/** An adblock rule without its modifiers, and what these say. */
function modifiers(text: string): [pattern: string, Modifiers] {
  const exception = text.startsWith("@@");
  const body = exception ? text.slice(2) : text;
  const at = body.startsWith("/") ? body.indexOf("$", body.lastIndexOf("/")) : body.indexOf("$");
  const all = new Map(at < 0 ? [] : body.slice(at + 1).split(",").map((m): [string, string] => {
    const [key = "", value = ""] = m.split("=");
    return [key.replace("~", ""), value];
  }));
  const keys = [...all.keys()];
  return [at < 0 ? body : body.slice(0, at), {
    exception, conditional: keys.some((k) => CONDITIONS.has(k)), important: all.has("important"), badfilter: all.has("badfilter"), unknown: keys.some((k) => !DNS_OPTIONS.has(k) && DNS_OPTIONS.has(k.toLowerCase())), browser: keys.some((k) => !DNS_MODIFIERS.has(k)), rewrite: all.get("dnsrewrite"),
  }];
}

function adblockLine(line: number, raw: string, reads: Reads): Rule | undefined {
  const text = withoutNote(raw, "adblock");
  if (isRangeException(text)) return rule(line, raw, { type: "browser", kind: "browser_network", target: text, effect: "allow" });
  if (COSMETIC.test(text)) return rule(line, raw, { type: "browser", kind: "browser_cosmetic", target: text, effect: text.includes("#@#") ? "allow" : "block" });
  const [body, { exception, conditional, important, badfilter, unknown, browser, rewrite }] = modifiers(text);
  const made = pattern(body, reads);
  if (!made || unknown) return undefined;
  // Core refuses some options and values. Which ones isn't known here, so a path with one is left out.
  if (made.type === "browser" && (browser || conditional || rewrite !== undefined)) return undefined;
  const shared = { ...made, conditional, important };
  const effect = exception ? "allow" : "block";
  if (browser || made.type === "browser") return rule(line, raw, { ...shared, type: "browser", kind: "browser_network", effect });
  if (badfilter) return rule(line, raw, { ...shared, effect: "badfilter" });
  const kind = made.type === "dns" ? "dns_exception" : made.kind;
  if (exception) return rule(line, raw, { ...shared, effect: "allow", kind, ...(rewrite === undefined ? {} : { answer: rewrite }) });
  if (rewrite !== undefined) return rule(line, raw, { ...shared, effect: "rewrite", kind: "dns_rewrite", answer: rewrite.split(";", 1)[0] });
  return rule(line, raw, shared);
}

function hostsLine(line: number, raw: string, reads: Reads): Rule[] {
  const [ip = "", ...names] = splitRule(raw).rule.split(/\s+/);
  if (!isAddress(ip) || names.length === 0 || !names.every((n) => NAME.test(n))) return [];
  const sinks = ip === "0.0.0.0" || ip === "::" || ip.startsWith("127.") || ip === "::1";
  return names.map((name) => rule(line, raw, { ...bareName(name, reads), ...(sinks ? {} : { effect: "rewrite" as const, kind: "dns_rewrite" as const, answer: ip }) }));
}

/** The names and addresses that a signature looks for. */
function signatureLine(line: number, raw: string): Rule[] {
  if (/\bdns[._]query\b/.test(raw)) {
    return [...raw.matchAll(/content:"([^"]+)"/g)].filter(([, name]) => NAME.test(name ?? "")).map(([, name]) =>
      rule(line, raw, { type: "dns", kind: "dns_subdomains", target: (name ?? "").toLowerCase() }));
  }
  const list = /^alert ip \[?([^\]\s]+)/.exec(raw)?.[1]?.split(",") ?? [];
  return list.filter(isAddress).map((ip) => rule(line, raw, address(ip)));
}
const isSignature = (raw: string) => /^(?:alert|drop|pass|reject)\s+\w+\s/.test(raw) && raw.includes("(") && /;\s?\)$/.test(raw);

function plainLine(line: number, raw: string, reads: Reads): Rule[] {
  const text = withoutNote(raw, "plain");
  if (isAddress(text)) return reads.format_options?.bare_ips === "ignore" ? [] : [rule(line, raw, address(text))];
  const zone = text.startsWith("*.") ? text.slice(2) : "";
  if (NAME.test(zone)) return [rule(line, raw, { type: "dns", kind: "dns_subdomains", target: zone.toLowerCase() })];
  return NAME.test(text) ? [rule(line, raw, bareName(text, reads))] : [];
}

/** The rules of one line; none for a comment or a line that can't be read. */
export function rulesOfLine(line: number, raw: string, reads: Reads): Rule[] {
  const format = reads.format ?? "adblock";
  if (format === "hosts") return hostsLine(line, raw, reads);
  if (format === "suricata") return isSignature(raw) ? signatureLine(line, raw) : [];
  if (format === "plain") return plainLine(line, raw, reads);
  const made = adblockLine(line, raw, reads);
  return made ? [made] : [];
}

export interface Parsed {
  rules: Rule[];
  signatures: { line: number; raw: string; disabled: boolean }[];
  comments: number[];
  /** Comments that hold a rule: it was switched off. */
  disabled: number[];
  errors: Schemas["ErrorSample"][];
  lines: number;
  mispType?: string;
}

function warninglist(text: string, parsed: Parsed): Parsed {
  let list: unknown;
  try {
    list = JSON.parse(text);
  } catch {
    parsed.errors.push({ line_no: 1, reason: "NotJson", text: text.slice(0, 80) });
    return parsed;
  }
  const { type, list: items } = list as { type?: unknown; list?: unknown };
  parsed.mispType = typeof type === "string" ? type : "string";
  for (const [i, item] of (Array.isArray(items) ? items : []).entries()) {
    if (typeof item === "string") parsed.rules.push(...rulesOfLine(i + 1, item, { format: "plain", format_options: { domains_as: type === "hostname" ? "subdomains" : "exact" } }));
  }
  return parsed;
}

const ADBLOCK_START = /^(?:@@|\||\/.+\/)/;
const startsWithAddress = (text: string) => isAddress(text.split(/[\s$^]/, 1)[0] ?? "");
const BARE_NAME = /^\S+\.[a-z\d-]+\^?$/i;
const looksLikeRule = (text: string, format: Format) =>
  format === "suricata" ? isSignature(text) : ADBLOCK_START.test(text) || startsWithAddress(text) || BARE_NAME.test(text);

/** A comment, which can hold a rule that was switched off. */
function readComment(parsed: Parsed, line: number, raw: string, reads: Reads) {
  const format = reads.format ?? "adblock";
  parsed.comments.push(line);
  const inner = raw.replace(/^[!#;]\s*/, "");
  if (!looksLikeRule(withoutNote(inner, format), format)) return;
  if (format === "suricata") parsed.signatures.push({ line, raw: inner, disabled: true });
  else if (rulesOfLine(line, inner, reads).length > 0) parsed.disabled.push(line);
}

function readRule(parsed: Parsed, line: number, raw: string, reads: Reads) {
  const signature = reads.format === "suricata" && isSignature(raw);
  if (signature) parsed.signatures.push({ line, raw, disabled: false });
  const rules = rulesOfLine(line, raw, reads);
  parsed.rules.push(...rules);
  if (rules.length === 0 && !signature) parsed.errors.push({ line_no: line, reason: "Unreadable", text: raw.slice(0, 200) });
}

export function parseText(text: string, reads: Reads): Parsed {
  const format = reads.format ?? "adblock";
  const lines = text.replace(/^\ufeff/, "").split(/\r?\n/);
  if (lines.at(-1) === "") lines.pop();
  const parsed: Parsed = { rules: [], signatures: [], comments: [], disabled: [], errors: [], lines: lines.length };
  if (format === "misp-warninglist") return text.trim() ? warninglist(text, parsed) : parsed;
  for (const [i, full] of lines.entries()) {
    const raw = full.trim();
    if (!raw || /^\[Adblock[^\]]*\]$/i.test(raw)) continue;
    if (isFeedComment(raw, format)) readComment(parsed, i + 1, raw, reads);
    else readRule(parsed, i + 1, raw, reads);
  }
  return parsed;
}

const v4 = (ip: string) => ip.split(".").reduce((n, part) => n * 256 + Number(part), 0);
/** Whether a range (`192.0.2.0/24`) holds an address. IPv6 ranges end at a group here. */
export function holds(range: string, ip: string): boolean {
  const [base = "", bits] = range.split("/");
  if (bits === undefined) return base === ip;
  if (V4.test(base)) return V4.test(ip) && Math.floor(v4(base) / 2 ** (32 - Number(bits))) === Math.floor(v4(ip) / 2 ** (32 - Number(bits)));
  return ip.startsWith(base.replace(/::$/, ":"));
}

/** Suffixes under which anyone can have a name. The names kept for examples are in none, so these stand for them. */
const SUFFIXES = new Map<string, Schemas["PslSection"]>([
  ["test", "icann"], ["invalid", "icann"], ["localhost", "icann"],
  ["blogs.example", "private"], ["pages.example", "private"], ["shops.example", "private"],
]);
export const suffixSection = (name: string) => SUFFIXES.get(name);

/** How broad a block is: of a whole suffix, a top-level domain or a very large range; undefined for an ordinary one. */
export function breadth(r: Rule): "broad" | "public_suffix" | "private_suffix" | undefined {
  if (r.effect !== "block" || r.type === "browser") return undefined;
  if (r.type === "ip") {
    const bits = Number(r.target.split("/")[1] ?? 128);
    const least = r.target.includes(":") ? 20 : 8;
    return bits < least ? "broad" : undefined;
  }
  if (r.kind !== "dns_subdomains") return undefined;
  const section = suffixSection(r.target);
  if (section) return section === "private" ? "private_suffix" : "public_suffix";
  return r.target.includes(".") ? undefined : "broad";
}

/**
 * What a block is written for, whatever its form and options: the rules that an ignore bundle takes out are those for
 * exactly the same name, address or range. None for a pattern.
 */
export const blockedTarget = (r: Rule) =>
  (r.effect === "block" && ["dns_exact", "dns_subdomains", "ip_literal", "ip_range"].includes(r.kind) ? r.target : undefined);

/** The name, address or range that a whole rule is written for; null for a wildcard, a pattern or a rule with conditions. */
export function ruleTarget(text: string): string | null {
  const { rule } = splitRule(text);
  if (isAddress(rule)) return rule.toLowerCase();
  const [, name] = /^\|{1,2}([\w.-]+)\^$/.exec(rule) ?? /^(?:(?:0\.0\.0\.0|127\.0\.0\.1)\s+)?([\w.-]+)$/.exec(rule) ?? [];
  return name?.toLowerCase() ?? null;
}
